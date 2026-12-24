# coding:utf8
from azure.mgmt.resource import ResourceManagementClient
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.compute import ComputeManagementClient
from azure.core.credentials import AccessToken
from azure.identity import ClientSecretCredential
import base64
import json
import logging
import threading
import time
import uuid
from urllib.parse import quote, urlparse

import requests


logger = logging.getLogger(__name__)

IMAGES = {
    "Debian_13_X64": {
        "display": "Debian 13 Trixie x64 Gen2（免费）",
        "architecture": "x64",
        "sku": "13-gen2",
        "publisher": "Debian",
        "os_type": "linux",
        "version": "latest",
        "offer": "debian-13",
    },
    "Debian_13_ARM64": {
        "display": "Debian 13 Trixie ARM64（免费）",
        "architecture": "arm64",
        "sku": "13-arm64",
        "publisher": "Debian",
        "os_type": "linux",
        "version": "latest",
        "offer": "debian-13",
    },
    "Ubuntu_26_04_X64": {
        "display": "Ubuntu Server 26.04 LTS x64 Gen2（免费）",
        "architecture": "x64",
        "sku": "server",
        "publisher": "Canonical",
        "os_type": "linux",
        "version": "latest",
        "offer": "ubuntu-26_04-lts",
    },
    "Ubuntu_26_04_ARM64": {
        "display": "Ubuntu Server 26.04 LTS ARM64 Gen2（免费）",
        "architecture": "arm64",
        "sku": "server-arm64",
        "publisher": "Canonical",
        "os_type": "linux",
        "version": "latest",
        "offer": "ubuntu-26_04-lts",
    },
    "WinData_2025": {
        "display": "Windows Server 2025 Datacenter（收费，含授权费）",
        "architecture": "x64",
        "sku": "2025-datacenter-smalldisk-g2",
        "publisher": "MicrosoftWindowsServer",
        "os_type": "windows",
        "version": "latest",
        "offer": "WindowsServer",
    },
}

SIZE_ARCHITECTURES = {
    "Standard_B1s": "x64",
    "Standard_B2ats_v2": "x64",
    "Standard_B2pts_v2": "arm64",
}


def is_size_image_compatible(size, image):
    return SIZE_ARCHITECTURES.get(size) == IMAGES.get(image, {}).get("architecture")


def is_windows_image(image):
    return IMAGES.get(image, {}).get("os_type") == "windows"


def image_reference(image):
    return {
        key: IMAGES[image][key]
        for key in ("publisher", "offer", "sku", "version")
    }


def _client_kwargs(proxies=None):
    """SDK kwargs: never inherit env proxies; use the account proxy if set."""
    kwargs = {"use_env_settings": False}
    if proxies:
        kwargs["proxies"] = proxies
    return kwargs


def create_credential_object(tenant_id, client_id, client_secret, proxies=None):
    print("生成身份证明对象")
    return ClientSecretCredential(
        tenant_id=tenant_id,
        client_id=client_id,
        client_secret=client_secret,
        **_client_kwargs(proxies),
    )


AZURE_CLI_CLIENT_ID = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
LOGIN_TOKEN_URL = "https://login.microsoftonline.com/{}/oauth2/v2.0/token"
MANAGEMENT_SCOPE = "https://management.azure.com/.default offline_access"
# 需要多重验证 / 条件访问、邮箱密码直登会被拒的错误码
_MFA_ERROR_CODES = {
    "AADSTS50076", "AADSTS50079", "AADSTS50072", "AADSTS50074",
    "AADSTS53003", "AADSTS53000", "AADSTS50158", "AADSTS500121",
}


def _login_session(proxies=None, session=None):
    request_session = session if session is not None else requests.Session()
    request_session.trust_env = False
    request_session.proxies = dict(proxies) if proxies else {}
    return request_session


def _parse_tenant_id(id_token):
    """从 id_token JWT payload 解析 tid；解析不到返回 None。"""
    if not id_token or not isinstance(id_token, str):
        return None
    parts = id_token.split(".")
    if len(parts) < 2:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except Exception:
        return None
    tid = claims.get("tid") if isinstance(claims, dict) else None
    return str(tid) if tid else None


def _login_error_message(payload, status_code):
    """把微软登录错误转成可展示的中文消息（绝不含密码）。"""
    description = ""
    codes = set()
    if isinstance(payload, dict):
        description = str(payload.get("error_description") or "")
        for code in payload.get("error_codes") or []:
            codes.add("AADSTS{}".format(code))
    for code in _MFA_ERROR_CODES | {"AADSTS50126", "AADSTS50034", "AADSTS50053"}:
        if code in description:
            codes.add(code)
    if "AADSTS50126" in codes:
        return "邮箱或密码不正确，请检查后重试"
    if codes & _MFA_ERROR_CODES:
        return ("该账号开了多重验证或条件访问，邮箱+密码直登不行；"
                "请改用能提取 API 三项的账号，或先在微软账号里关闭多重验证再试")
    if "AADSTS50034" in codes:
        return "这个邮箱不是微软账号，请检查邮箱是否填对"
    if "AADSTS50053" in codes:
        return "该账号已被锁定或需要先在网页登录处理，请先在浏览器登录一次该账号再试"
    summary = description.splitlines()[0][:200] if description else ""
    if summary:
        return "密码登录失败：{}".format(summary)
    return "密码登录失败（HTTP {}），请检查邮箱、账号密码和所选代理".format(status_code)


def _post_token(tenant, data, proxies=None, session=None):
    request_session = _login_session(proxies=proxies, session=session)
    response = request_session.post(
        LOGIN_TOKEN_URL.format(tenant or "organizations"),
        data=data,
        headers={"Accept": "application/json"},
        timeout=30,
    )
    try:
        payload = response.json()
    except Exception:
        payload = None
    if not 200 <= response.status_code < 300 or not isinstance(payload, dict) \
            or not payload.get("access_token"):
        raise RuntimeError(_login_error_message(payload, response.status_code))
    return payload


def password_login(email, password, proxies=None, session=None):
    """用邮箱+密码登录微软（ROPC），返回 access/refresh token 与 tenant。

    密码只用于这一次登录请求，不落库、不写日志。提不了 API 三项
    （服务主体）的账号走这条路；开了多重验证的账号会被微软拒绝。
    """
    payload = _post_token(
        "organizations",
        {
            "client_id": AZURE_CLI_CLIENT_ID,
            "grant_type": "password",
            "username": email,
            "password": password,
            "scope": MANAGEMENT_SCOPE + " openid profile",
        },
        proxies=proxies,
        session=session,
    )
    refresh_token = payload.get("refresh_token")
    if not refresh_token:
        raise RuntimeError("登录成功但微软没有返回 refresh token，无法保存授权，请重试")
    return {
        "access_token": payload["access_token"],
        "refresh_token": refresh_token,
        "tenant_id": _parse_tenant_id(payload.get("id_token")),
        "expires_in": payload.get("expires_in"),
    }


class RefreshTokenCredential:
    """用 refresh token 给 Azure SDK 提供 access token 的凭据对象。

    缓存 access token 到过期前 5 分钟；续期拿到新 refresh token 时
    调用 on_refresh(new_token) 回调持久化。
    """

    def __init__(self, tenant_id, refresh_token, proxies=None, on_refresh=None,
                 session=None):
        self.tenant_id = tenant_id or "organizations"
        self.refresh_token = refresh_token
        self.proxies = proxies
        self.on_refresh = on_refresh
        self._session = session
        self._lock = threading.Lock()
        self._cached_token = None
        self._cached_expires_on = 0

    def get_token(self, *scopes, **kwargs):
        with self._lock:
            now = time.time()
            if self._cached_token and self._cached_expires_on > now + 300:
                return AccessToken(self._cached_token, int(self._cached_expires_on))
            try:
                payload = _post_token(
                    self.tenant_id,
                    {
                        "client_id": AZURE_CLI_CLIENT_ID,
                        "grant_type": "refresh_token",
                        "refresh_token": self.refresh_token,
                        "scope": MANAGEMENT_SCOPE,
                    },
                    proxies=self.proxies,
                    session=self._session,
                )
            except RuntimeError as error:
                raise RuntimeError(
                    "登录授权已失效（{}），请编辑该账号重新填邮箱+密码授权".format(error)
                ) from error
            expires_in = payload.get("expires_in") or 3600
            try:
                expires_in = int(expires_in)
            except (TypeError, ValueError):
                expires_in = 3600
            self._cached_token = payload["access_token"]
            self._cached_expires_on = now + expires_in
            new_refresh = payload.get("refresh_token")
            if new_refresh and new_refresh != self.refresh_token:
                self.refresh_token = new_refresh
                if self.on_refresh is not None:
                    try:
                        self.on_refresh(new_refresh)
                    except Exception:
                        logger.exception("保存新的 refresh token 失败")
            return AccessToken(self._cached_token, int(self._cached_expires_on))


def create_user_credential_object(tenant_id, refresh_token, proxies=None,
                                  on_refresh=None):
    """邮箱+密码登录授权模式的凭据对象（refresh token 续期）。"""
    return RefreshTokenCredential(
        tenant_id, refresh_token, proxies=proxies, on_refresh=on_refresh
    )


def validate_credential(subscription_id, credential, proxies=None):
    """通过一次只读请求验证身份信息和订阅访问权限。"""
    resource_client = ResourceManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    next(iter(resource_client.resource_groups.list()), None)


MANAGEMENT_ENDPOINT = "https://management.azure.com"
SUBSCRIPTIONS_API_VERSION = "2022-12-01"


class SubscriptionLookupError(RuntimeError):
    """订阅自动查询失败；消息可直接展示，不含任何密钥。"""


def fetch_subscriptions(credential, proxies=None, session=None):
    """列出服务主体能访问的订阅；走账号所选代理，直连忽略环境代理。"""
    token = credential.get_token(MANAGEMENT_ENDPOINT + "/.default").token
    request_session = session if session is not None else requests.Session()
    request_session.trust_env = False
    request_session.proxies = dict(proxies) if proxies else {}
    url = "{}/subscriptions?api-version={}".format(
        MANAGEMENT_ENDPOINT, SUBSCRIPTIONS_API_VERSION
    )
    headers = {"Authorization": "Bearer {}".format(token), "Accept": "application/json"}
    subscriptions = []
    for _ in range(20):
        response = request_session.get(url, headers=headers, timeout=25)
        if not 200 <= response.status_code < 300:
            raise SubscriptionLookupError(
                "自动查询订阅失败（HTTP {}），请检查 appId、tenant、"
                "password 和所选代理，或手动填写 sub_id".format(response.status_code)
            )
        payload = response.json()
        values = payload.get("value") if isinstance(payload, dict) else None
        if isinstance(values, list):
            for item in values:
                if isinstance(item, dict) and item.get("subscriptionId"):
                    subscriptions.append({
                        "subscription_id": str(item["subscriptionId"]),
                        "display_name": str(item.get("displayName") or ""),
                        "state": str(item.get("state") or ""),
                    })
        next_link = payload.get("nextLink") if isinstance(payload, dict) else None
        if not next_link:
            return subscriptions
        parsed = urlparse(next_link)
        if parsed.scheme != "https" or parsed.netloc.lower() != "management.azure.com":
            raise SubscriptionLookupError("自动查询订阅时返回了无效的分页地址，请手动填写 sub_id")
        url = next_link
    raise SubscriptionLookupError("自动查询订阅时分页过多，请手动填写 sub_id")


def fetch_subscription_status(subscription_id, credential, proxies=None, session=None):
    """查询单个订阅状态；走账号所选代理，直连忽略环境代理。

    返回 dict(state/display_name/spending_limit/quota_id)，后两项可为 None。
    失败抛 RuntimeError 中文消息，不含任何密钥。
    """
    try:
        token = credential.get_token(MANAGEMENT_ENDPOINT + "/.default").token
    except Exception as error:
        raise RuntimeError("查询订阅状态失败：获取登录令牌失败，凭据可能已失效") from error
    request_session = session if session is not None else requests.Session()
    request_session.trust_env = False
    request_session.proxies = dict(proxies) if proxies else {}
    url = "{}/subscriptions/{}?api-version={}".format(
        MANAGEMENT_ENDPOINT, subscription_id, SUBSCRIPTIONS_API_VERSION
    )
    headers = {"Authorization": "Bearer {}".format(token), "Accept": "application/json"}
    try:
        response = request_session.get(url, headers=headers, timeout=25)
    except Exception as error:
        raise RuntimeError("查询订阅状态失败：网络请求失败，请检查所选代理") from error
    if not 200 <= response.status_code < 300:
        raise RuntimeError(
            "查询订阅状态失败（HTTP {}），订阅可能已失效或凭据无权访问".format(
                response.status_code)
        )
    try:
        payload = response.json()
    except Exception as error:
        raise RuntimeError("查询订阅状态失败：微软返回了无法解析的数据") from error
    if not isinstance(payload, dict):
        raise RuntimeError("查询订阅状态失败：微软返回了无法解析的数据")
    policies = payload.get("subscriptionPolicies")
    if not isinstance(policies, dict):
        policies = {}
    return {
        "state": str(payload.get("state") or ""),
        "display_name": str(payload.get("displayName") or ""),
        "spending_limit": policies.get("spendingLimit") or None,
        "quota_id": policies.get("quotaId") or None,
    }


def resolve_subscription_id(credential, proxies=None, session=None):
    """sub_id 留空时自动查询：只有一个 Enabled 就用它，多个则提示手填。"""
    subscriptions = fetch_subscriptions(credential, proxies=proxies, session=session)
    enabled = [s for s in subscriptions if s["state"].lower() == "enabled"]
    if len(enabled) == 1:
        return enabled[0]["subscription_id"]
    if len(enabled) > 1:
        names = "、".join(
            s["display_name"] or s["subscription_id"] for s in enabled
        )
        raise SubscriptionLookupError(
            "这个账号能访问多个订阅（{}），请手动填写要用的 sub_id".format(names)
        )
    raise SubscriptionLookupError(
        "没有查到可用的（Enabled）订阅，请确认提取命令已成功授权，"
        "或手动填写 sub_id"
    )


ALLOWED_LOCATIONS_POLICY_ID = "b86dabb9-b578-4d7b-b842-3b45e95769a1"
POLICY_API_VERSION = "2022-06-01"


def parse_allowed_locations(payload):
    """从策略分配列表解析可用地区。

    返回 None 表示没有地区限制策略；返回列表（可能为空）表示有策略，
    多条策略取交集。兼容 listOfAllowedLocations 与 allowedLocations 两种参数名。
    """
    assignments = payload.get("value") if isinstance(payload, dict) else None
    if not isinstance(assignments, list):
        return None
    allowed = None
    for assignment in assignments:
        if not isinstance(assignment, dict):
            continue
        properties = assignment.get("properties") or {}
        definition_id = str(properties.get("policyDefinitionId") or "")
        if not definition_id.lower().endswith(ALLOWED_LOCATIONS_POLICY_ID):
            continue
        parameters = properties.get("parameters") or {}
        values = None
        for name in ("listOfAllowedLocations", "allowedLocations"):
            parameter = parameters.get(name)
            if isinstance(parameter, dict) and isinstance(parameter.get("value"), list):
                values = parameter["value"]
                break
        if values is None:
            continue
        locations = []
        for value in values:
            code = str(value).strip().lower()
            if code and code not in locations:
                locations.append(code)
        if allowed is None:
            allowed = locations
        else:
            allowed = [code for code in allowed if code in locations]
    return allowed


def fetch_allowed_locations(subscription_id, credential, proxies=None, session=None):
    """查询订阅的地区限制策略；无策略返回 None，查询失败抛异常。

    必须走账号所选代理；直连时 trust_env=False，不受环境变量代理影响。
    """
    token = credential.get_token(MANAGEMENT_ENDPOINT + "/.default").token
    request_session = session if session is not None else requests.Session()
    request_session.trust_env = False
    request_session.proxies = dict(proxies) if proxies else {}
    url = (
        "{}/subscriptions/{}/providers/Microsoft.Authorization/policyAssignments"
        "?api-version={}&$filter=atScope()"
    ).format(MANAGEMENT_ENDPOINT, quote(str(subscription_id), safe=""), POLICY_API_VERSION)
    headers = {"Authorization": "Bearer {}".format(token), "Accept": "application/json"}
    combined = None
    for _ in range(20):
        response = request_session.get(url, headers=headers, timeout=25)
        if not 200 <= response.status_code < 300:
            raise RuntimeError(
                "查询可用地区失败（HTTP {}）".format(response.status_code)
            )
        payload = response.json()
        page_allowed = parse_allowed_locations(payload)
        if page_allowed is not None:
            if combined is None:
                combined = page_allowed
            else:
                combined = [code for code in combined if code in page_allowed]
        next_link = payload.get("nextLink") if isinstance(payload, dict) else None
        if not next_link:
            return combined
        parsed = urlparse(next_link)
        if parsed.scheme != "https" or parsed.netloc.lower() != "management.azure.com":
            raise RuntimeError("查询可用地区时返回了无效的分页地址")
        url = next_link
    raise RuntimeError("查询可用地区时分页过多")


def create_resource_group(subscription_id, credential, tag, location, proxies=None):
    print("Create Resource Group")
    credential = credential
    resource_client = ResourceManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    RESOURCE_GROUP_NAME = tag
    LOCATION = location
    rg_result = resource_client.resource_groups.create_or_update(RESOURCE_GROUP_NAME,
                                                                 {
                                                                     "location": LOCATION
                                                                 }
                                                                 )


def create_or_update_vm(subscription_id, credential, tag, location, username, password, size, os, custom, disk, proxies=None, ipv6=False):
    compute_client = ComputeManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    RESOURCE_GROUP_NAME = tag
    VNET_NAME = ("vnet-" + tag)
    SUBNET_NAME = ("subnet-" + tag)
    IP_NAME = ("ip-" + tag)
    IP6_NAME = ("ip6-" + tag)
    IP_CONFIG_NAME = ("ipconfig-" + tag)
    NIC_NAME = ("nicname-" + tag)
    NSG_NAME = ("nsg-" + tag)
    LOCATION = location
    VM_NAME = tag
    USERNAME = username
    PASSWORD = password
    SIZE = size
    DISK = disk
    CUSTOM = custom
    network_client = NetworkManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    try:
        print("Create VNET")
        poller = network_client.virtual_networks.begin_create_or_update(RESOURCE_GROUP_NAME,
                                                                        VNET_NAME,
                                                                        {
                                                                            "location": LOCATION,
                                                                            "address_space": {
                                                                                "address_prefixes": (
                                                                                    ["10.0.0.0/16", "fd00:db8:deca::/48"]
                                                                                    if ipv6 else ["10.0.0.0/16"]
                                                                                )
                                                                            }
                                                                        }
                                                                        )
        vnet_result = poller.result()
        print("Create Subnets")
        poller = network_client.subnets.begin_create_or_update(RESOURCE_GROUP_NAME,
                                                               VNET_NAME, SUBNET_NAME,
                                                               (
                                                                   {"address_prefixes": ["10.0.0.0/24", "fd00:db8:deca::/64"]}
                                                                   if ipv6 else {"address_prefix": "10.0.0.0/24"}
                                                               )
                                                               )
        subnet_result = poller.result()
        print("Create Public IP")
        public_ip_parameters = {
            "location": LOCATION,
            "sku": {"name": "Standard"},
            "public_ip_allocation_method": "Static",
            "public_ip_address_version": "IPV4"
        }
        poller = network_client.public_ip_addresses.begin_create_or_update(
            RESOURCE_GROUP_NAME, IP_NAME, public_ip_parameters)
        ip_address_result = poller.result()
        ip6_address_result = None
        if ipv6:
            print("Create Public IPv6")
            poller = network_client.public_ip_addresses.begin_create_or_update(
                RESOURCE_GROUP_NAME, IP6_NAME, {
                    "location": LOCATION,
                    "sku": {"name": "Standard"},
                    "public_ip_allocation_method": "Static",
                    "public_ip_address_version": "IPV6",
                })
            ip6_address_result = poller.result()
        print("Create Network Security Group")
        # Azure 不允许一条 NSG 规则里混放 IPv4 和 IPv6 前缀
        # (ResourceCannotContainAddressPrefixesFromDifferentAddressFamilies)，
        # 双栈时 IPv4、IPv6 各一条：IPv4 优先级 100，IPv6 紧跟 101
        # （同方向优先级不能重复）。
        def allow_rule(name, prefixes, priority, direction):
            return {
                "name": name,
                "protocol": "*",
                "source_port_range": "*",
                "destination_port_range": "*",
                "source_address_prefixes": prefixes,
                "destination_address_prefixes": prefixes,
                "access": "Allow",
                "priority": priority,
                "direction": direction,
            }
        if ipv6:
            security_rules = [
                allow_rule("allow-all-inbound", ["0.0.0.0/0"], 100, "Inbound"),
                allow_rule("allow-all-inbound-ipv6", ["::/0"], 101, "Inbound"),
                allow_rule("allow-all-outbound", ["0.0.0.0/0"], 100, "Outbound"),
                allow_rule("allow-all-outbound-ipv6", ["::/0"], 101, "Outbound"),
            ]
        else:
            security_rules = [
                allow_rule("allow-all-inbound", ["0.0.0.0/0"], 100, "Inbound"),
                allow_rule("allow-all-outbound", ["0.0.0.0/0"], 100, "Outbound"),
            ]
        poller = network_client.network_security_groups.begin_create_or_update(
            RESOURCE_GROUP_NAME,
            NSG_NAME,
            {
                "location": LOCATION,
                "security_rules": security_rules
            }
        )
        security_group_result = poller.result()
        print("Create Interface")
        ip_configurations = [{
            "name": IP_CONFIG_NAME,
            "subnet": {"id": subnet_result.id},
            "private_ip_address_version": "IPv4",
            "primary": True,
            "public_ip_address": {"id": ip_address_result.id},
        }]
        if ipv6:
            ip_configurations.append({
                "name": IP_CONFIG_NAME + "-v6",
                "subnet": {"id": subnet_result.id},
                "private_ip_address_version": "IPv6",
                "primary": False,
                "public_ip_address": {"id": ip6_address_result.id},
            })
        poller = network_client.network_interfaces.begin_create_or_update(RESOURCE_GROUP_NAME,
                                                                          NIC_NAME,
                                                                          {
                                                                              "location": LOCATION,
                                                                              # 加速网络：2 核以上机型支持，B1s(1核)不支持
                                                                              "enable_accelerated_networking": "B1s" not in SIZE,
                                                                              "ip_configurations": ip_configurations,
                                                                              "network_security_group": {
                                                                                  "id": security_group_result.id
                                                                              }
                                                                          }
                                                                          )
        nic_result = poller.result()
        print("Create VM")
        vm_parameters = {
            "location": LOCATION,
            "storage_profile": {
                "osDisk": {
                    "createOption": "fromImage",
                    "diskSizeGB": DISK,
                    "managedDisk": {"storageAccountType": "Premium_LRS"}
                },
                "image_reference": image_reference(os)
            },
            "hardware_profile": {"vm_size": SIZE},
            "os_profile": {
                "computer_name": VM_NAME,
                "admin_username": USERNAME,
                "admin_password": PASSWORD,
                "customdata": CUSTOM
            },
            "network_profile": {"network_interfaces": [{"id": nic_result.id}]}
        }
        poller = compute_client.virtual_machines.begin_create_or_update(
            RESOURCE_GROUP_NAME, VM_NAME, vm_parameters)
        vm_result = poller.result()
        print("Create VM {} successful".format(tag))
        return {
            "ipv4": getattr(ip_address_result, "ip_address", None),
            "ipv6": getattr(ip6_address_result, "ip_address", None) if ipv6 else None,
        }
    except Exception:
        logger.exception("Create VM %s failed; deleting resource group %s", tag, tag)
        try:
            delete_vm(subscription_id, credential, tag, proxies=proxies)
        except Exception:
            logger.exception("Failed to delete resource group %s after VM creation failure", tag)
        raise


def start_vm(subscription_id, credential, resource_group, vm_name, proxies=None):
    compute_client = ComputeManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    async_vm_start = compute_client.virtual_machines.begin_start(resource_group, vm_name)
    async_vm_start.wait()


def stop_vm(subscription_id, credential, resource_group, vm_name, proxies=None):
    compute_client = ComputeManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    async_vm_deallocate = compute_client.virtual_machines.begin_deallocate(resource_group, vm_name)
    async_vm_deallocate.wait()


def delete_vm(subscription_id, credential, resource_group, proxies=None):
    resource_client = ResourceManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    resource_client.resource_groups.begin_delete(resource_group).result()


def _find_public_ip_config(network_client, vm, version):
    """找到指定版本（IPV4/IPV6）公网 IP 所在的网卡配置。"""
    nic_reference = vm.network_profile.network_interfaces[0]
    nic_resource_group, nic_name = resource_id_parts(nic_reference.id)
    nic = network_client.network_interfaces.get(nic_resource_group, nic_name)
    for configuration in nic.ip_configurations or []:
        reference = getattr(configuration, "public_ip_address", None)
        if not reference or not getattr(reference, "id", None):
            continue
        public_ip_resource_group, public_ip_name = resource_id_parts(reference.id)
        public_ip = network_client.public_ip_addresses.get(
            public_ip_resource_group, public_ip_name)
        version_value = getattr(public_ip, "public_ip_address_version", None)
        ip_version = str(getattr(version_value, "value", version_value) or "IPV4").upper()
        if ip_version == version:
            return (nic_resource_group, nic_name, nic, configuration,
                    public_ip_resource_group, public_ip_name, public_ip)
    raise RuntimeError("未找到可替换的公网 {}".format(
        "IPv6" if version == "IPV6" else "IPv4"))


def change_ip(subscription_id, credential, resource_group_name, vm_name,
              version="IPV4", proxies=None):
    compute_client = ComputeManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    network_client = NetworkManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    vm = compute_client.virtual_machines.get(resource_group_name, vm_name)

    try:
        (nic_resource_group, nic_name, nic, ip_configuration,
         public_ip_resource_group, public_ip_name, public_ip) = _find_public_ip_config(
            network_client, vm, version)
    except (AttributeError, IndexError, ValueError):
        logger.exception("VM %s/%s has no replaceable public %s address",
                         resource_group_name, vm_name, version)
        raise RuntimeError("未找到可替换的公网 {}".format(
            "IPv6" if version == "IPV6" else "IPv4"))

    allocation_method = str(getattr(public_ip.public_ip_allocation_method, "value",
                                    public_ip.public_ip_allocation_method)).lower()
    if allocation_method == "dynamic":
        logger.info("Changing dynamic public IP for VM %s/%s by deallocating and starting it",
                    resource_group_name, vm_name)
        compute_client.virtual_machines.begin_deallocate(resource_group_name, vm_name).wait()
        time.sleep(10)
        compute_client.virtual_machines.begin_start(resource_group_name, vm_name).wait()
        return

    if allocation_method != "static":
        logger.error("VM %s/%s public IP %s uses unsupported allocation method %s",
                     resource_group_name, vm_name, public_ip_name, public_ip.public_ip_allocation_method)
        raise RuntimeError("不支持的公网 IP 分配方式")

    replacement_ip_name = "{}-{}".format(public_ip_name[:71], uuid.uuid4().hex[:8])
    replacement_parameters = {
        "location": public_ip.location,
        "sku": {"name": "Standard"},
        "public_ip_allocation_method": "Static",
        "public_ip_address_version": version
    }
    if public_ip.zones:
        replacement_parameters["zones"] = public_ip.zones

    try:
        ip_configuration.public_ip_address = None
        network_client.network_interfaces.begin_create_or_update(
            nic_resource_group, nic_name, nic).result()
        network_client.public_ip_addresses.begin_delete(
            public_ip_resource_group, public_ip_name).result()
        logger.info("Creating replacement static public %s %s for VM %s/%s",
                    version, replacement_ip_name, resource_group_name, vm_name)
        replacement_ip = network_client.public_ip_addresses.begin_create_or_update(
            public_ip_resource_group, replacement_ip_name, replacement_parameters).result()
        ip_configuration.public_ip_address = {"id": replacement_ip.id}
        network_client.network_interfaces.begin_create_or_update(
            nic_resource_group, nic_name, nic).result()
        logger.info("Changed static public %s for VM %s/%s", version,
                    resource_group_name, vm_name)
        return "新{}：{}".format("IPv6" if version == "IPV6" else "IPv4",
                                  replacement_ip.ip_address or replacement_ip_name)
    except Exception:
        logger.exception("Failed to replace static public %s for VM %s/%s",
                         version, resource_group_name, vm_name)
        raise


def delete_public_ip(subscription_id, credential, resource_group_name, vm_name,
                     version="IPV6", proxies=None):
    """单独删除公网 IPv4 或 IPv6，不动机器本身。

    IPv6：连网卡上的 IPv6 配置一起移除。IPv4：主配置保留，只摘掉公网 IP。
    """
    compute_client = ComputeManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    network_client = NetworkManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    vm = compute_client.virtual_machines.get(resource_group_name, vm_name)
    try:
        (nic_resource_group, nic_name, nic, ip_configuration,
         public_ip_resource_group, public_ip_name, public_ip) = _find_public_ip_config(
            network_client, vm, version)
    except (AttributeError, IndexError, ValueError):
        logger.exception("VM %s/%s has no deletable public %s address",
                         resource_group_name, vm_name, version)
        raise RuntimeError("未找到可删除的公网 {}".format(
            "IPv6" if version == "IPV6" else "IPv4"))
    if version == "IPV6":
        nic.ip_configurations = [
            configuration for configuration in nic.ip_configurations
            if configuration is not ip_configuration]
    else:
        ip_configuration.public_ip_address = None
    network_client.network_interfaces.begin_create_or_update(
        nic_resource_group, nic_name, nic).result()
    network_client.public_ip_addresses.begin_delete(
        public_ip_resource_group, public_ip_name).result()
    logger.info("Deleted public %s for VM %s/%s", version,
                resource_group_name, vm_name)

def resource_id_parts(resource_id):
    """从 ARM 资源 ID 中提取资源组和资源名称。"""
    parts = resource_id.strip("/").split("/")
    resource_groups_index = next(index for index, part in enumerate(parts) if part.lower() == "resourcegroups")
    return parts[resource_groups_index + 1], parts[-1]


def enum_value(value):
    return getattr(value, "value", value) if value is not None else None


def vm_power_state(compute_client, resource_group, vm_name):
    instance_view = compute_client.virtual_machines.instance_view(resource_group, vm_name)
    for status in getattr(instance_view, "statuses", []) or []:
        code = getattr(status, "code", "") or ""
        if code.lower().startswith("powerstate/"):
            state = code.split("/", 1)[1].lower()
            return {
                "running": "运行中",
                "starting": "启动中",
                "stopping": "停止中",
                "stopped": "已停止",
                "deallocating": "释放中",
                "deallocated": "已停止并释放",
            }.get(state, getattr(status, "display_status", None) or state)
    return "未知"


def vm_network_addresses(network_client, vm):
    private_ips = []
    public_ips = []
    has_ipv4_public = False
    has_ipv6_public = False
    network_profile = getattr(vm, "network_profile", None)
    for nic_reference in getattr(network_profile, "network_interfaces", []) or []:
        nic_resource_group, nic_name = resource_id_parts(nic_reference.id)
        nic = network_client.network_interfaces.get(nic_resource_group, nic_name)
        for ip_configuration in getattr(nic, "ip_configurations", []) or []:
            private_ip = getattr(ip_configuration, "private_ip_address", None)
            if private_ip:
                private_ips.append(private_ip)
            public_ip_reference = getattr(ip_configuration, "public_ip_address", None)
            if not public_ip_reference or not getattr(public_ip_reference, "id", None):
                continue
            public_ip_resource_group, public_ip_name = resource_id_parts(public_ip_reference.id)
            public_ip = network_client.public_ip_addresses.get(public_ip_resource_group, public_ip_name)
            public_ip_address = getattr(public_ip, "ip_address", None)
            if public_ip_address:
                public_ips.append(public_ip_address)
            version_value = getattr(public_ip, "public_ip_address_version", None)
            ip_version = str(getattr(version_value, "value", version_value) or "").upper()
            if ip_version == "IPV6" or (public_ip_address and ":" in public_ip_address):
                has_ipv6_public = True
            else:
                has_ipv4_public = True
    return private_ips, public_ips, has_ipv4_public, has_ipv6_public


def list_vms(subscription_id, credential, proxies=None):
    network_client = NetworkManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    compute_client = ComputeManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    virtual_machines = []
    for vm in compute_client.virtual_machines.list_all():
        resource_group, _ = resource_id_parts(vm.id)
        details_error = None
        try:
            (private_ips, public_ips,
             has_ipv4_public, has_ipv6_public) = vm_network_addresses(network_client, vm)
            power_state = vm_power_state(compute_client, resource_group, vm.name)
        except Exception:
            logger.exception("Failed to load details for VM %s/%s", resource_group, vm.name)
            private_ips, public_ips = [], []
            has_ipv4_public = has_ipv6_public = False
            power_state = "读取失败"
            details_error = "部分详情读取失败"

        hardware_profile = getattr(vm, "hardware_profile", None)
        storage_profile = getattr(vm, "storage_profile", None)
        os_disk = getattr(storage_profile, "os_disk", None)
        virtual_machines.append({
            "name": vm.name,
            "resource_group": resource_group,
            "location": getattr(vm, "location", None) or "-",
            "size": enum_value(getattr(hardware_profile, "vm_size", None)) or "-",
            "os_type": enum_value(getattr(os_disk, "os_type", None)) or "-",
            "power_state": power_state,
            "private_ips": private_ips,
            "public_ips": public_ips,
            "has_ipv4_public": has_ipv4_public,
            "has_ipv6_public": has_ipv6_public,
            "details_error": details_error,
        })
    return sorted(virtual_machines, key=lambda item: (item["resource_group"].lower(), item["name"].lower()))

def device_code_start(proxies=None, session=None):
    request_session = _login_session(proxies=proxies, session=session)
    response = request_session.post(
        "https://login.microsoftonline.com/organizations/oauth2/v2.0/devicecode",
        data={"client_id": AZURE_CLI_CLIENT_ID, "scope": MANAGEMENT_SCOPE + " openid profile"},
        headers={"Accept": "application/json"}, timeout=30)
    payload = response.json() if response.content else {}
    if not response.ok or not payload.get("device_code"):
        raise RuntimeError("获取 MFA 授权码失败，请重试")
    return payload

def device_code_poll(device_code, proxies=None, session=None):
    request_session = _login_session(proxies=proxies, session=session)
    response = request_session.post(
        LOGIN_TOKEN_URL.format("organizations"),
        data={"client_id": AZURE_CLI_CLIENT_ID,
              "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
              "device_code": device_code},
        headers={"Accept": "application/json"}, timeout=30)
    payload = response.json() if response.content else {}
    if response.ok and payload.get("access_token"):
        return {"status": "ok", "refresh_token": payload.get("refresh_token"),
                "tenant_id": _parse_tenant_id(payload.get("id_token"))}
    error = payload.get("error") if isinstance(payload, dict) else None
    if error in ("authorization_pending", "slow_down"):
        return {"status": "pending"}
    return {"status": "error", "message": _login_error_message(payload, response.status_code)}

def quota_usage(subscription_id, credential, locations, proxies=None):
    client = ComputeManagementClient(credential, subscription_id, **_client_kwargs(proxies))
    rows = []
    for location in locations:
        try:
            for usage in client.usage.list(location):
                name = getattr(getattr(usage, "name", None), "value", "") or ""
                if name.lower() in ("standardbasv2family", "standardbpsv2family", "standardbsfamily"):
                    label = {"standardbasv2family": "B2ats_v2 免费", "standardbpsv2family": "B2pts_v2 免费", "standardbsfamily": "B1s 免费"}.get(name.lower(), getattr(getattr(usage, "name", None), "localized_value", name))
                    rows.append({"location": location, "name": label,
                                 "current": usage.current_value, "limit": usage.limit})
        except Exception:
            logger.exception("quota query failed %s", location)
    return rows
