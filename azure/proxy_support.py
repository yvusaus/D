"""Outbound proxy helpers for Azure API calls.

A proxy is stored as separate fields (scheme/host/port/username/password)
and only turned into a URL at call time, so the password never has to be
rendered back into a page.
"""

import ipaddress
import re
import time
from urllib.parse import quote

import requests


PROXY_SCHEMES = ("http", "https", "socks5", "socks5h")
PROXY_TEST_URL = "https://api.ipify.org?format=json"
PROXY_TEST_TIMEOUT_SECONDS = 8

_HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def normalize_host(host):
    """Return the host without surrounding brackets, or '' if empty."""
    host = (host or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1].strip()
    return host


def validate_host(host):
    """True for a valid IPv4/IPv6 address or hostname."""
    host = normalize_host(host)
    if not host or len(host) > 253:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    return bool(_HOSTNAME_PATTERN.fullmatch(host))


def build_proxy_url(scheme, host, port, username="", password=""):
    scheme = (scheme or "http").strip().lower()
    host = normalize_host(host)
    try:
        ip = ipaddress.ip_address(host)
        host_part = "[{}]".format(host) if ip.version == 6 else host
    except ValueError:
        host_part = host
    auth = ""
    if username:
        auth = quote(username, safe="")
        if password:
            auth += ":" + quote(password, safe="")
        auth += "@"
    elif password:
        auth = ":" + quote(password, safe="") + "@"
    return "{}://{}{}:{}".format(scheme, auth, host_part, int(port))


def proxies_dict(proxy_url):
    if not proxy_url:
        return None
    return {"http": proxy_url, "https": proxy_url}


def test_proxy(proxy_url, session=None, timeout=PROXY_TEST_TIMEOUT_SECONDS):
    """Request a fixed exit-IP endpoint through the proxy.

    Returns a dict with ok/exit_ip/elapsed_ms/message. The message never
    contains the proxy URL (which may embed the password).
    """
    request_session = session or requests.Session()
    request_session.trust_env = False
    started = time.monotonic()
    try:
        response = request_session.get(
            PROXY_TEST_URL,
            proxies=proxies_dict(proxy_url),
            timeout=timeout,
        )
    except requests.RequestException as error:
        return {
            "ok": False,
            "exit_ip": None,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "message": "连接失败（{}），请检查代理地址、端口和账号密码".format(
                error.__class__.__name__
            ),
        }
    elapsed_ms = int((time.monotonic() - started) * 1000)
    if response.status_code != 200:
        return {
            "ok": False,
            "exit_ip": None,
            "elapsed_ms": elapsed_ms,
            "message": "代理返回 HTTP {}，请检查代理是否可用".format(response.status_code),
        }
    try:
        exit_ip = str(response.json().get("ip") or "").strip()
        ipaddress.ip_address(exit_ip)
    except (ValueError, AttributeError):
        return {
            "ok": False,
            "exit_ip": None,
            "elapsed_ms": elapsed_ms,
            "message": "代理已连通，但出口 IP 响应无法解析",
        }
    return {
        "ok": True,
        "exit_ip": exit_ip,
        "elapsed_ms": elapsed_ms,
        "message": "连接成功",
    }
