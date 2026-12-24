#!/bin/bash
# 微软云开机面板 一键安装：Docker -> 拉源码构建 -> 启动面板 -> 管理员 yvus(随机密码)
# 用法: bash install-panel.sh [域名]   不填域名则只装面板本体，之后自行配反代/HTTPS
set -e
export DEBIAN_FRONTEND=noninteractive
[ "$(id -u)" = "0" ] || { echo "请用 root 运行"; exit 1; }
DOMAIN="${1:-}"
if [ -n "$DOMAIN" ]; then BIND=127.0.0.1; SECURE=1; else BIND=0.0.0.0; SECURE=0; fi

echo "=== 1. 基础组件 ==="
apt-get update -y >/tmp/apt.log 2>&1
apt-get install -y curl wget ca-certificates openssl git >>/tmp/apt.log 2>&1
echo APT_OK

echo "=== 2. BBR + TCP调优(64MB) ==="
printf "net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n" > /etc/sysctl.d/99-bbr.conf
printf "net.core.rmem_max=67108864\nnet.core.wmem_max=67108864\nnet.ipv4.tcp_rmem=4096 87380 67108864\nnet.ipv4.tcp_wmem=4096 65536 67108864\nnet.ipv4.tcp_slow_start_after_idle=0\n" > /etc/sysctl.d/99-tcp-tune.conf
sysctl --system >/dev/null 2>&1 || true
echo "tcp_congestion_control=$(cat /proc/sys/net/ipv4/tcp_congestion_control)"

echo "=== 3. swap(内存小于1.5G时加2G) ==="
MEM_KB=$(awk '/MemTotal/{print $2}' /proc/meminfo)
if [ "$MEM_KB" -lt 1572864 ] && [ ! -f /swapfile ]; then
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile
  grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  echo SWAP_OK
else
  echo SWAP_SKIP
fi

echo "=== 4. Docker ==="
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | bash >/tmp/docker-install.log 2>&1 || { tail -20 /tmp/docker-install.log; exit 1; }
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker --version

echo "=== 5. 拉面板源码并构建 ==="
rm -rf /root/ds-src
git clone --depth 1 https://github.com/yvusaus/D.git /root/ds-src >/tmp/git.log 2>&1 || { tail -20 /tmp/git.log; exit 1; }
cd /root/ds-src && docker build -q -t azure-manager-proxy . >/tmp/build.log 2>&1 || { tail -20 /tmp/build.log; exit 1; }
echo BUILD_OK

echo "=== 6. 启动面板 ==="
mkdir -p /root/azure-data
docker rm -f az >/dev/null 2>&1 || true
docker run -d --name az --restart unless-stopped -e AZURE_MANAGER_SECURE_COOKIE=${SECURE:-1} -p ${BIND:-127.0.0.1}:18888:18888 -v /root/azure-data:/root/azure azure-manager-proxy >/dev/null
for i in $(seq 1 30); do curl -s -o /dev/null http://127.0.0.1:18888/login && break; sleep 1; done
curl -s -o /dev/null -w "面板本机检查 HTTP %{http_code}\n" http://127.0.0.1:18888/login

echo "=== 7. 管理员账号(用户名 yvus, 随机密码) ==="
if [ -f /root/.ds-admin ]; then
  ADMIN_PASS=$(sed -n 's/^password=//p' /root/.ds-admin)
  echo "已有管理员记录，保留原密码"
else
  ADMIN_PASS="Aa1!$(openssl rand -base64 18 | tr -d '/+=' | head -c 20)"
  printf "username=yvus\npassword=%s\n" "$ADMIN_PASS" > /root/.ds-admin
  chmod 600 /root/.ds-admin
fi
docker exec az flask admin yvus "$ADMIN_PASS" >/dev/null
echo ADMIN_OK

echo "=== 8. 管理命令 ds ==="
cat > /usr/local/bin/ds <<'DS_EOF'
#!/bin/bash
case "$1" in
  status|"")
    docker ps --filter name=az
    curl -s -o /dev/null -w "面板本机 HTTP %{http_code}\n" http://127.0.0.1:18888/login
    ;;
  restart) docker restart az ;;
  log) docker logs -f az ;;
  link|passwd)
    echo "面板管理员用户名: yvus"
    if [ -f /root/.ds-admin ]; then
      echo "面板管理员密码: $(sed -n 's/^password=//p' /root/.ds-admin)"
    else
      echo "未找到密码记录文件 /root/.ds-admin"
    fi
    ;;
  reset)
    NEW_PASS="Aa1!$(openssl rand -base64 18 | tr -d '/+=' | head -c 20)"
    docker exec az flask admin yvus "$NEW_PASS" >/dev/null
    printf "username=yvus\npassword=%s\n" "$NEW_PASS" > /root/.ds-admin
    chmod 600 /root/.ds-admin
    echo "新密码: $NEW_PASS"
    ;;
  update)
    cd /root/ds-src && git pull && docker build -q -t azure-manager-proxy . >/dev/null
    if [ -f /etc/nginx/sites-enabled/ds-panel ]; then BIND=127.0.0.1; SECURE=1; else BIND=0.0.0.0; SECURE=0; fi
    docker rm -f az >/dev/null
    docker run -d --name az --restart unless-stopped -e AZURE_MANAGER_SECURE_COOKIE=$SECURE -p $BIND:18888:18888 -v /root/azure-data:/root/azure azure-manager-proxy >/dev/null
    echo UPDATE_OK
    ;;
  uninstall)
    docker rm -f az >/dev/null 2>&1 || true
    docker rmi azure-manager-proxy >/dev/null 2>&1 || true
    echo "面板已卸载（Docker/Nginx/证书/面板数据保留）"
    ;;
  *) echo "用法: ds [status|restart|log|link(看用户名密码)|reset(重置密码)|update(更新面板)|uninstall(卸载面板)]" ;;
esac
DS_EOF
chmod +x /usr/local/bin/ds

if [ -n "$DOMAIN" ]; then
  echo "=== 9. Nginx 反代 + HTTPS 证书 ($DOMAIN) ==="
  apt-get install -y nginx certbot python3-certbot-nginx >>/tmp/apt.log 2>&1
  cat > /etc/nginx/sites-available/ds <<NGINX_EOF
server {
    listen 80;
    server_name $DOMAIN;
    location / {
        proxy_pass http://127.0.0.1:18888;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
    }
}
NGINX_EOF
  ln -sf /etc/nginx/sites-available/ds /etc/nginx/sites-enabled/ds
  rm -f /etc/nginx/sites-enabled/default
  nginx -t && systemctl reload nginx
  certbot --nginx -d "$DOMAIN" --non-interactive --agree-tos --register-unsafely-without-email --redirect || echo "证书申请失败：确认域名已解析到本机且80/443放行后，手动运行 certbot --nginx -d $DOMAIN"
  PANEL_URL="https://$DOMAIN"
else
  PUBLIC_IP=$(curl -s -4 --max-time 10 ifconfig.me || echo "本机IP")
  PANEL_URL="http://$PUBLIC_IP:18888（未配域名，HTTP 明文访问；后台安全组放行 TCP 18888）"
fi

echo ""
echo "================ 安装完成 ================"
echo "面板地址: $PANEL_URL"
echo "管理员用户名: yvus"
echo "管理员密码: $ADMIN_PASS"
echo "管理命令: ds status | ds link(看用户名密码) | ds reset(重置密码) | ds restart | ds log | ds update | ds uninstall"
echo "数据备份: /root/azure-data 里的 database.db 和 .master-key 一起备份"
echo "=========================================="
