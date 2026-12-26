import base64
import binascii
import json
import os
import re
import secrets
import string
import time
import uuid
from math import ceil
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Lock
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import click
from azure.core.exceptions import ClientAuthenticationError, HttpResponseError
from flask import Flask, abort, flash, has_request_context, jsonify, redirect, render_template, request, session, url_for
from flask_login import LoginManager, UserMixin, current_user, login_required, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, or_, text
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix

import function
import cost_management
import proxy_support
from credential_security import (
    CredentialCipher,
    derive_session_key,
    load_master_key,
)


VM_LOCATIONS = [
    ("eastasia", "香港"),
    ("southeastasia", "新加坡"),
    ("indonesiacentral", "印度尼西亚中部"),
    ("malaysiawest", "马来西亚西部"),
    ("japanwest", "日本大阪"),
    ("japaneast", "日本东京"),
    ("koreacentral", "韩国中部"),
    ("koreasouth", "韩国南部"),
    ("newzealandnorth", "新西兰北部"),
    ("northcentralus", "美国中北部"),
    ("westus", "美国西部"),
    ("westus2", "美国西部 2"),
    ("westus3", "美国西部 3"),
    ("centralus", "美国中部"),
    ("westcentralus", "美国中西部"),
    ("eastus", "美国东部"),
    ("eastus2", "美国东部 2"),
    ("southcentralus", "美国中南部"),
    ("mexicocentral", "墨西哥中部"),
    ("chilecentral", "智利中部"),
    ("australiaeast", "澳大利亚东部"),
    ("northeurope", "欧洲北部"),
    ("westeurope", "欧洲西部"),
    ("uksouth", "英国南部"),
    ("southafricanorth", "南非北部"),
    ("canadacentral", "加拿大中部"),
    ("austriaeast", "奥地利东部"),
    ("belgiumcentral", "比利时中部"),
    ("denmarkeast", "丹麦东部"),
    ("francecentral", "法国中部"),
    ("germanywestcentral", "德国中西部"),
    ("italynorth", "意大利北部"),
    ("norwayeast", "挪威东部"),
    ("polandcentral", "波兰中部"),
    ("spaincentral", "西班牙中部"),
    ("swedencentral", "瑞典中部"),
    ("switzerlandnorth", "瑞士北部"),
    ("switzerlandwest", "瑞士西部"),
    ("israelcentral", "以色列中部"),
    ("uaenorth", "阿联酋北部"),
    ("qatarcentral", "卡塔尔中部"),
    ("brazilsouth", "巴西南部"),
    ("australiacentral", "澳大利亚中部"),
    ("australiasoutheast", "澳大利亚东南部"),
    ("centralindia", "印度中部"),
    ("indiasouthcentral", "印度中南部"),
    ("southindia", "印度南部"),
    ("westindia", "印度西部"),
    ("ukwest", "英国西部"),
    ("canadaeast", "加拿大东部"),
]
VM_SIZES = [
    ("Standard_B2ats_v2", "B2ats_v2（2 核 1 GB，AMD，免费，配 x64 系统）"),
    ("Standard_B2pts_v2", "B2pts_v2（2 核 1 GB，ARM，免费，配 ARM64 系统）"),
    ("Standard_B1s", "B1s（1 核 1 GB，AMD，免费，配 x64 系统）"),
]
DISK_SIZES = (64, 128, 256)
LOCATION_LABELS = dict(VM_LOCATIONS)
DEFAULT_LOCATION = "southeastasia"
PREFERRED_LOCATION_ORDER = ("southeastasia", "malaysiawest", "japaneast", "japanwest", "koreacentral", "eastasia", "indonesiacentral", "koreasouth", "newzealandnorth", "australiaeast", "centralus", "eastus", "eastus2", "westus", "westus2", "westus3", "northcentralus", "southcentralus", "westcentralus", "northeurope", "westeurope", "uksouth")


def location_display(code):
    label = LOCATION_LABELS.get(code)
    return "{}（{}）".format(label, code) if label else code


def default_location_for(allowed_locations):
    if allowed_locations:
        for code in PREFERRED_LOCATION_ORDER:
            if code in allowed_locations:
                return code
        return allowed_locations[0]
    return DEFAULT_LOCATION


def location_options_for(credential_record):
    allowed_locations = credential_record.get_allowed_locations()
    if not allowed_locations:
        return VM_LOCATIONS
    order={c:i for i,c in enumerate(PREFERRED_LOCATION_ORDER)}
    return [(code, LOCATION_LABELS.get(code, code)) for code in sorted(allowed_locations, key=lambda c: order.get(c, 99))]
ACCOUNT_PAGE_SIZE = 10
PAGE_SIZE_OPTIONS = (10, 20, 50)
DEFAULT_VM_CACHE_DAYS = 1
MIN_VM_CACHE_DAYS = 1
MAX_VM_CACHE_DAYS = 30
SECONDS_PER_DAY = 24 * 60 * 60
MAX_REQUEST_BYTES = 256 * 1024
SESSION_LIFETIME_HOURS = 8
LOGIN_IP_FAILURE_LIMIT = 5
LOGIN_IP_WINDOW_SECONDS = 5 * 60
LOGIN_ACCOUNT_FAILURE_LIMIT = 10
LOGIN_ACCOUNT_WINDOW_SECONDS = 15 * 60
LOGIN_LOCK_SECONDS = 15 * 60
LOGIN_ATTEMPT_MAX_KEYS = 5000
LOGIN_AUDIT_MAX_RECORDS = 2000
TASK_STATUSES = ("排队中", "执行中", "成功", "失败", "中断")
ACTIVE_TASK_STATUSES = ("排队中", "执行中")
RESOURCE_GROUP_PATTERN = re.compile(r"^[A-Za-z0-9_.()\-]{1,90}$")
VM_USERNAME_ALPHABET = string.ascii_lowercase + string.digits
VM_PASSWORD_ALPHABET = string.ascii_letters + string.digits + "!@#%_-"


master_key, master_key_source, generated_key_path = load_master_key()
credential_cipher = CredentialCipher(master_key)


def environment_flag(name, default):
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() not in {"0", "false", "no", "off"}


app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)
database_uri = os.environ.get(
    "AZURE_MANAGER_DATABASE_URI",
    "sqlite:///{}".format(os.path.join(app.root_path, "database.db")),
)
app.config["SQLALCHEMY_DATABASE_URI"] = database_uri
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SECRET_KEY"] = derive_session_key(master_key)
app.config["SESSION_COOKIE_SECURE"] = environment_flag(
    "AZURE_MANAGER_SECURE_COOKIE",
    True,
)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=SESSION_LIFETIME_HOURS)
app.config["MAX_CONTENT_LENGTH"] = MAX_REQUEST_BYTES
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "请先登录后再访问此页面"
login_manager.needs_refresh_message = "请重新登录后再访问此页面"
task_executor = ThreadPoolExecutor(max_workers=max(1, int(os.environ.get("AZURE_MANAGER_WORKERS", "4"))))
cost_cache = {}
cost_rate_limit_cooldowns = {}
cost_query_locks = {}
cost_cache_lock = Lock()
vm_cache = {}
vm_query_locks = {}
vm_cache_lock = Lock()
login_ip_attempts = {}
login_account_attempts = {}
login_attempts_lock = Lock()
COST_CACHE_SECONDS = 1800
COST_RATE_LIMIT_COOLDOWN_SECONDS = 60
COST_API_SUPPORTED = "supported"
COST_API_UNSUPPORTED = "unsupported"
DEFAULT_TIMEZONE = "Asia/Shanghai"
TIMEZONE_OPTIONS = (
    ("Asia/Shanghai", "上海（Asia/Shanghai）"),
    ("Asia/Hong_Kong", "香港（Asia/Hong_Kong）"),
    ("Asia/Tokyo", "东京（Asia/Tokyo）"),
    ("Asia/Seoul", "首尔（Asia/Seoul）"),
    ("Asia/Singapore", "新加坡（Asia/Singapore）"),
    ("Australia/Sydney", "悉尼（Australia/Sydney）"),
    ("Europe/London", "伦敦（Europe/London）"),
    ("Europe/Paris", "巴黎（Europe/Paris）"),
    ("America/New_York", "纽约（America/New_York）"),
    ("America/Los_Angeles", "洛杉矶（America/Los_Angeles）"),
    ("UTC", "协调世界时（UTC）"),
)


class ErrorReferenceException(RuntimeError):
    """携带已记录的公开错误编号，避免异常上抛时重复生成编号。"""


def friendly_error_message(error, context="操作失败"):
    """将常见 Azure 异常转换为可直接展示的中文提示。"""
    if isinstance(error, ErrorReferenceException):
        return str(error)

    error_text = str(error)
    message = None
    if "AADSTS7000222" in error_text:
        message = "Azure password已过期，请编辑该管理账户并更新凭据"
    elif "AADSTS7000215" in error_text:
        message = "Azure password无效，请确认填写的是 password 值而不是密钥 ID"
    elif "AADSTS700016" in error_text:
        message = "Azure 应用不存在或 tenant 不匹配，请检查 appId 和 tenant"
    elif isinstance(error, ClientAuthenticationError):
        message = "Azure 身份验证失败，请检查 appId、password 和 tenant"
    elif isinstance(error, HttpResponseError):
        response = getattr(error, "response", None)
        status_code = getattr(error, "status_code", None) or getattr(response, "status_code", None)
        messages = {
            401: "Azure 身份验证失败，请更新该管理账户的凭据",
            403: "Azure 权限不足，请检查应用权限和订阅授权",
            404: "Azure 资源不存在或已被删除，请刷新后重试",
            409: "Azure 资源当前状态不允许此操作，请稍后重试",
            429: "Azure 请求过于频繁，请稍后重试",
        }
        message = messages.get(status_code, "Azure 操作失败，请查看应用日志了解详细原因")

    if message is not None:
        app.logger.warning("%s: %s", context, error)
        return message

    error_reference = uuid.uuid4().hex[:10].upper()
    app.logger.error(
        "%s，错误编号=%s",
        context,
        error_reference,
        exc_info=(type(error), error, error.__traceback__),
    )
    return "操作失败，请联系管理员并提供错误编号：{}".format(error_reference)


def csrf_token():
    token = session.get("_csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


def user_timezone_name(user=None):
    if user is None:
        if not has_request_context() or not current_user.is_authenticated:
            return DEFAULT_TIMEZONE
        user = current_user
    timezone_name = getattr(user, "timezone", None)
    try:
        ZoneInfo(timezone_name or DEFAULT_TIMEZONE)
    except (TypeError, ValueError, ZoneInfoNotFoundError):
        return DEFAULT_TIMEZONE
    return timezone_name or DEFAULT_TIMEZONE


def format_local_datetime(value, timezone_name=None, date_format="%Y-%m-%d %H:%M:%S"):
    if value is None:
        return ""
    if not isinstance(value, datetime):
        return str(value)
    source = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    target_timezone = user_timezone_name() if timezone_name is None else timezone_name
    try:
        return source.astimezone(ZoneInfo(target_timezone)).strftime(date_format)
    except (TypeError, ValueError, ZoneInfoNotFoundError):
        return source.astimezone(ZoneInfo(DEFAULT_TIMEZONE)).strftime(date_format)


app.jinja_env.filters["local_datetime"] = format_local_datetime


@app.before_request
def validate_csrf_token():
    if request.method != "POST":
        return None
    expected = session.get("_csrf_token", "")
    provided = request.form.get("csrf_token", "")
    if expected and provided and secrets.compare_digest(expected, provided):
        return None
    flash("页面已过期，请刷新后重新提交")
    return redirect(url_for("index" if current_user.is_authenticated else "login"))


@app.errorhandler(ClientAuthenticationError)
@app.errorhandler(HttpResponseError)
def azure_request_failed(error):
    flash(friendly_error_message(error, context="Azure 请求失败"))
    return redirect(url_for("index"))


@app.errorhandler(400)
def bad_request(error):
    return render_template("500.html", message="请求参数不正确"), 400


@app.errorhandler(401)
def unauthorized(error):
    return redirect(url_for("login"))


@app.errorhandler(404)
def page_not_found(error):
    return render_template("404.html"), 404


@app.errorhandler(413)
def request_too_large(error):
    return render_template(
        "500.html",
        message="请求内容过大，不能超过 256 KB",
    ), 413


@app.errorhandler(500)
def internal_server_error(error):
    original_error = getattr(error, "original_exception", None) or error
    message = friendly_error_message(original_error, context="未处理请求异常")
    return render_template("500.html", message=message), 500


class Proxy(db.Model):
    """Outbound proxy an Azure account can use for API calls."""

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), nullable=False, unique=True)
    scheme = db.Column(db.String(10), nullable=False, default="http")
    host = db.Column(db.String(253), nullable=False)
    port = db.Column(db.Integer, nullable=False)
    username = db.Column(db.String(120), nullable=True)
    password = db.Column(db.Text, nullable=True)
    last_test_ok = db.Column(db.Boolean, nullable=True)
    last_test_exit_ip = db.Column(db.String(45), nullable=True)
    last_test_elapsed_ms = db.Column(db.Integer, nullable=True)
    last_test_message = db.Column(db.String(200), nullable=True)
    last_test_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at = db.Column(
        db.DateTime,
        nullable=False,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    def get_password(self):
        return credential_cipher.decrypt(self.password) if self.password else ""

    def set_password(self, plaintext):
        self.password = credential_cipher.encrypt(plaintext) if plaintext else None

    def url(self):
        return proxy_support.build_proxy_url(
            self.scheme, self.host, self.port,
            self.username or "", self.get_password(),
        )

    def proxies(self):
        return proxy_support.proxies_dict(self.url())

    @property
    def display_address(self):
        host = proxy_support.normalize_host(self.host)
        if ":" in host and not host.startswith("["):
            host = "[{}]".format(host)
        return "{}://{}:{}".format(self.scheme, host, self.port)

    @property
    def account_count(self):
        return Credential.query.filter_by(proxy_id=self.id).count()


SUBSCRIPTION_STATE_LABELS = {
    "Enabled": "正常",
    "Warn": "警告",
    "PastDue": "欠费",
    "Disabled": "已停用",
    "Deleted": "已删除",
}

SUBSCRIPTION_STATE_BADGE_CLASSES = {
    "Enabled": "text-bg-success",
    "Warn": "text-bg-warning",
    "PastDue": "text-bg-danger",
    "Disabled": "text-bg-danger",
    "Deleted": "text-bg-secondary",
}


class Credential(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    proxy_id = db.Column(
        db.Integer, db.ForeignKey("proxy.id"), nullable=True, index=True
    )
    proxy = db.relationship("Proxy", backref=db.backref("credentials", lazy=True))
    account = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(254), nullable=True)
    remark = db.Column(db.Text, nullable=True)
    client_id = db.Column(db.String(254), nullable=False)
    auth_type = db.Column(db.String(20), nullable=False, default="sp")
    client_secret = db.Column(db.Text, nullable=False)
    tenant_id = db.Column(db.String(60), nullable=False)
    subscription_id = db.Column(db.String(60), nullable=False)
    cost_api_status = db.Column(db.String(20), nullable=True)
    allowed_locations = db.Column(db.Text, nullable=True)
    subscription_state = db.Column(db.String(30), nullable=True)
    subscription_state_checked_at = db.Column(db.DateTime, nullable=True)
    updated_at = db.Column(
        db.DateTime,
        nullable=False,
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
    )

    def get_allowed_locations(self):
        if not self.allowed_locations:
            return []
        try:
            values = json.loads(self.allowed_locations)
        except (TypeError, ValueError):
            return []
        if not isinstance(values, list):
            return []
        locations = []
        for value in values:
            code = str(value).strip().lower()
            if code and code not in locations:
                locations.append(code)
        return locations

    def set_allowed_locations(self, locations):
        self.allowed_locations = (
            json.dumps(list(locations), ensure_ascii=False)
            if locations is not None else None
        )

    @property
    def subscription_state_label(self):
        return SUBSCRIPTION_STATE_LABELS.get(
            self.subscription_state, self.subscription_state or "未查询")

    @property
    def subscription_state_badge_class(self):
        return SUBSCRIPTION_STATE_BADGE_CLASSES.get(
            self.subscription_state, "text-bg-light border")

    @property
    def allowed_locations_display(self):
        locations = self.get_allowed_locations()
        if not locations:
            return "未限制/未查到"
        return "、".join(location_display(code) for code in locations)

    def get_client_secret(self):
        return credential_cipher.decrypt(self.client_secret)

    def set_client_secret(self, plaintext):
        self.client_secret = credential_cipher.encrypt(plaintext)


class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20))
    password_hash = db.Column(db.String(128))
    timezone = db.Column(db.String(64), nullable=False, default=DEFAULT_TIMEZONE)
    vm_cache_days = db.Column(db.Integer, nullable=False, default=DEFAULT_VM_CACHE_DAYS)
    default_vm_script = db.Column(db.Text, nullable=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password, method="pbkdf2:sha256")

    def validate_password(self, password):
        return check_password_hash(self.password_hash, password)

    def get_default_vm_script(self):
        return credential_cipher.decrypt(self.default_vm_script) if self.default_vm_script else ""

    def set_default_vm_script(self, base64_script):
        self.default_vm_script = (
            credential_cipher.encrypt(base64_script) if base64_script else None
        )


class OperationLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    credential_id = db.Column(db.Integer, nullable=True)
    account = db.Column(db.String(120), nullable=False)
    action = db.Column(db.String(30), nullable=False)
    target = db.Column(db.String(180), nullable=False)
    status = db.Column(db.String(20), nullable=False)
    detail = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    finished_at = db.Column(db.DateTime, nullable=True)

    @property
    def duration_seconds(self):
        end_time = self.finished_at or datetime.utcnow()
        return max(0, int((end_time - self.created_at).total_seconds()))


class LoginAudit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(120), nullable=False)
    ip_address = db.Column(db.String(45), nullable=False)
    status = db.Column(db.String(20), nullable=False)
    detail = db.Column(db.String(120), nullable=False)
    user_agent = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


def migrate_credential_secrets():
    encrypted_values_present = False
    try:
        for credential in Credential.query.all():
            if credential_cipher.is_encrypted(credential.client_secret):
                encrypted_values_present = True
                credential.get_client_secret()
            else:
                credential.set_client_secret(credential.client_secret)
        db.session.commit()
    except Exception:
        db.session.rollback()
        if master_key_source == "generated" and encrypted_values_present and generated_key_path:
            generated_key_path.unlink(missing_ok=True)
        raise


def migrate_credential_updated_at():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(Credential.__tablename__)}
    if "updated_at" in columns:
        return

    timestamp_type = "DATETIME" if db.engine.dialect.name in {"sqlite", "mysql"} else "TIMESTAMP"
    with db.engine.begin() as connection:
        connection.execute(text(
            "ALTER TABLE credential ADD COLUMN updated_at {}".format(timestamp_type)
        ))
        connection.execute(text(
            "UPDATE credential SET updated_at = CURRENT_TIMESTAMP WHERE updated_at IS NULL"
        ))


def migrate_credential_cost_api_status():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(Credential.__tablename__)}
    if "cost_api_status" in columns:
        return

    with db.engine.begin() as connection:
        connection.execute(text(
            "ALTER TABLE credential ADD COLUMN cost_api_status VARCHAR(20)"
        ))


def migrate_credential_proxy_id():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(Credential.__tablename__)}
    if "proxy_id" in columns:
        return
    with db.engine.begin() as connection:
        connection.execute(text(
            "ALTER TABLE credential ADD COLUMN proxy_id INTEGER"
        ))


def migrate_credential_allowed_locations():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(Credential.__tablename__)}
    if "allowed_locations" in columns:
        return
    with db.engine.begin() as connection:
        connection.execute(text(
            "ALTER TABLE credential ADD COLUMN allowed_locations TEXT"
        ))


def migrate_credential_email_remark():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(Credential.__tablename__)}
    with db.engine.begin() as connection:
        if "email" not in columns:
            connection.execute(text(
                "ALTER TABLE credential ADD COLUMN email VARCHAR(254)"
            ))
        if "remark" not in columns:
            connection.execute(text(
                "ALTER TABLE credential ADD COLUMN remark TEXT"
            ))


def migrate_credential_auth_type():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(Credential.__tablename__)}
    with db.engine.begin() as connection:
        if "auth_type" not in columns:
            connection.execute(text(
                "ALTER TABLE credential ADD COLUMN auth_type VARCHAR(20) DEFAULT 'sp'"
            ))
        connection.execute(text(
            "UPDATE credential SET auth_type = 'sp' "
            "WHERE auth_type IS NULL OR auth_type = ''"
        ))


def migrate_credential_subscription_state():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(Credential.__tablename__)}
    with db.engine.begin() as connection:
        if "subscription_state" not in columns:
            connection.execute(text(
                "ALTER TABLE credential ADD COLUMN subscription_state VARCHAR(30)"
            ))
        if "subscription_state_checked_at" not in columns:
            timestamp_type = "DATETIME" if db.engine.dialect.name in {"sqlite", "mysql"} else "TIMESTAMP"
            connection.execute(text(
                "ALTER TABLE credential ADD COLUMN subscription_state_checked_at {}".format(timestamp_type)
            ))


def migrate_user_timezone():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(User.__tablename__)}
    if "timezone" not in columns:
        with db.engine.begin() as connection:
            connection.execute(text(
                "ALTER TABLE user ADD COLUMN timezone VARCHAR(64)"
            ))
    with db.engine.begin() as connection:
        connection.execute(
            text("UPDATE user SET timezone = :timezone WHERE timezone IS NULL OR timezone = ''"),
            {"timezone": DEFAULT_TIMEZONE},
        )


def migrate_user_default_vm_script():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(User.__tablename__)}
    if "default_vm_script" in columns:
        return

    with db.engine.begin() as connection:
        connection.execute(text(
            "ALTER TABLE user ADD COLUMN default_vm_script TEXT"
        ))


def migrate_user_vm_cache_days():
    inspector = inspect(db.engine)
    columns = {column["name"] for column in inspector.get_columns(User.__tablename__)}
    if "vm_cache_days" not in columns:
        with db.engine.begin() as connection:
            connection.execute(text(
                "ALTER TABLE user ADD COLUMN vm_cache_days INTEGER"
            ))
    with db.engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE user SET vm_cache_days = :cache_days "
                "WHERE vm_cache_days IS NULL "
                "OR vm_cache_days < :minimum "
                "OR vm_cache_days > :maximum"
            ),
            {
                "cache_days": DEFAULT_VM_CACHE_DAYS,
                "minimum": MIN_VM_CACHE_DAYS,
                "maximum": MAX_VM_CACHE_DAYS,
            },
        )


def mark_interrupted_operations():
    now = datetime.utcnow()
    stale_operations = OperationLog.query.filter(OperationLog.status.in_(ACTIVE_TASK_STATUSES)).all()
    for operation_log in stale_operations:
        operation_log.status = "中断"
        operation_log.detail = "应用重启，任务执行结果未知，请检查 Azure 中的实际状态"
        operation_log.finished_at = now
    if stale_operations:
        db.session.commit()


def ensure_database_schema():
    with app.app_context():
        db.create_all()
        migrate_credential_proxy_id()
        migrate_credential_updated_at()
        migrate_credential_cost_api_status()
        migrate_credential_allowed_locations()
        migrate_credential_email_remark()
        migrate_credential_auth_type()
        migrate_credential_subscription_state()
        migrate_user_timezone()
        migrate_user_default_vm_script()
        migrate_user_vm_cache_days()
        migrate_credential_secrets()
        mark_interrupted_operations()


ensure_database_schema()


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


def selected_proxy(proxy_id):
    if not proxy_id:
        return None
    return Proxy.query.get(proxy_id)


def proxies_for_proxy(proxy_record):
    return proxy_record.proxies() if proxy_record is not None else None


def account_proxies(credential_record):
    return proxies_for_proxy(getattr(credential_record, "proxy", None))


def _persist_refresh_token(credential_id, new_refresh_token):
    """续期拿到新 refresh token 时加密写回数据库；失败只记日志。"""
    try:
        with app.app_context():
            from sqlalchemy.orm import sessionmaker
            session = sessionmaker(bind=db.engine)()
            try:
                record = session.get(Credential, credential_id)
                if record is not None and record.auth_type == "user":
                    record.client_secret = credential_cipher.encrypt(new_refresh_token)
                    session.commit()
            finally:
                session.close()
    except Exception:
        app.logger.exception("保存账号 %s 的新 refresh token 失败", credential_id)


def azure_credential(credential_record):
    if getattr(credential_record, "auth_type", None) == "user":
        credential_id = credential_record.id
        return function.create_user_credential_object(
            credential_record.tenant_id,
            credential_record.get_client_secret(),
            proxies=account_proxies(credential_record),
            on_refresh=lambda token: _persist_refresh_token(credential_id, token),
        )
    return function.create_credential_object(
        credential_record.tenant_id,
        credential_record.client_id,
        credential_record.get_client_secret(),
        proxies=account_proxies(credential_record),
    )


def query_allowed_locations(subscription_id, credential, proxies):
    """返回 (名单或 None, 提示语)；查询失败不阻止加账号。"""
    try:
        locations = function.fetch_allowed_locations(
            subscription_id, credential, proxies=proxies
        )
    except Exception as error:
        app.logger.warning("查询账号可用地区失败: %s", error)
        return None, "可用地区查询失败，创建 VM 时请自行确认地区（学生账号通常只允许约 5 个地区）"
    if locations:
        return locations, "可用地区：" + "、".join(
            location_display(code) for code in locations
        )
    return None, "未查到地区限制，创建 VM 时可任选地区（默认新加坡）"


def query_subscription_state(subscription_id, credential, proxies):
    """返回 (state 或 None, 提示语)；查询失败不阻止加/编辑账号。"""
    try:
        status = function.fetch_subscription_status(
            subscription_id, credential, proxies=proxies
        )
    except Exception as error:
        app.logger.warning("查询订阅状态失败: %s", error)
        return None, ""
    state = (status or {}).get("state") or None
    if not state:
        return None, ""
    label = SUBSCRIPTION_STATE_LABELS.get(state, state)
    return state, "订阅状态：{}".format(label)


def clear_proxy_user_caches(proxy_id):
    for credential_record in Credential.query.filter_by(proxy_id=proxy_id).all():
        clear_cost_cache(credential_record.id)
        clear_vm_cache(credential_record.id)


def clear_cost_cache(credential_id):
    with cost_cache_lock:
        cost_cache.pop(credential_id, None)
        cost_rate_limit_cooldowns.pop(credential_id, None)


def clear_vm_cache(credential_id):
    with vm_cache_lock:
        vm_cache.pop(credential_id, None)


def vm_query_lock(credential_id):
    with vm_cache_lock:
        return vm_query_locks.setdefault(credential_id, Lock())


def vm_cache_signature(credential_record):
    proxy_record = getattr(credential_record, "proxy", None)
    return (
        credential_record.client_id,
        credential_record.tenant_id,
        credential_record.subscription_id,
        credential_record.proxy_id,
        proxy_record.updated_at.isoformat()
        if proxy_record is not None and proxy_record.updated_at else None,
    )


def cached_vm_list(credential_record, now, cache_seconds):
    signature = vm_cache_signature(credential_record)
    with vm_cache_lock:
        cached = vm_cache.get(credential_record.id)
        if not cached or cached["signature"] != signature:
            return None
        if now - cached["created_at"] >= cache_seconds:
            vm_cache.pop(credential_record.id, None)
            return None
        return cached["vms"]


def get_cached_vm_list(credential_record, cache_days, force_refresh=False):
    cache_seconds = cache_days * SECONDS_PER_DAY
    if not force_refresh:
        cached = cached_vm_list(credential_record, time.monotonic(), cache_seconds)
        if cached is not None:
            return cached

    with vm_query_lock(credential_record.id):
        if force_refresh:
            clear_vm_cache(credential_record.id)
        else:
            cached = cached_vm_list(credential_record, time.monotonic(), cache_seconds)
            if cached is not None:
                return cached

        credential = azure_credential(credential_record)
        vms = function.list_vms(
            credential_record.subscription_id, credential,
            proxies=account_proxies(credential_record),
        )
        for vm in vms:
            vm["location"] = LOCATION_LABELS.get(vm.get("location"), vm.get("location"))
        with vm_cache_lock:
            vm_cache[credential_record.id] = {
                "signature": vm_cache_signature(credential_record),
                "created_at": time.monotonic(),
                "vms": vms,
            }
        return vms


def cost_query_lock(credential_id):
    with cost_cache_lock:
        return cost_query_locks.setdefault(credential_id, Lock())


def cost_cache_signature(credential_record):
    proxy_record = getattr(credential_record, "proxy", None)
    return (
        credential_record.client_id,
        credential_record.tenant_id,
        credential_record.subscription_id,
        credential_record.proxy_id,
        proxy_record.updated_at.isoformat()
        if proxy_record is not None and proxy_record.updated_at else None,
    )


def cached_cost_overview(credential_record, now, allow_expired=False):
    signature = cost_cache_signature(credential_record)
    with cost_cache_lock:
        cached = cost_cache.get(credential_record.id)
        if not cached or cached["signature"] != signature:
            return None
        if not allow_expired and now - cached["created_at"] >= COST_CACHE_SECONDS:
            return None
        return cached["overview"]


def rate_limit_remaining(credential_id, now):
    with cost_cache_lock:
        cooldown_until = cost_rate_limit_cooldowns.get(credential_id, 0)
        if cooldown_until <= now:
            cost_rate_limit_cooldowns.pop(credential_id, None)
            return 0
        return max(1, ceil(cooldown_until - now))


def stale_cost_overview(overview, retry_after):
    stale = dict(overview)
    stale["warnings"] = list(overview.get("warnings", [])) + [
        "Azure 费用接口正在限流，当前显示缓存数据，可在 {} 秒后刷新".format(retry_after)
    ]
    stale["is_stale"] = True
    return stale


def get_cached_cost_overview(credential_record, force_refresh=False):
    now = time.monotonic()
    cached = cached_cost_overview(credential_record, now)
    if cached is not None and not force_refresh:
        return cached

    retry_after = rate_limit_remaining(credential_record.id, now)
    if retry_after:
        stale = cached_cost_overview(credential_record, now, allow_expired=True)
        if stale is not None:
            return stale_cost_overview(stale, retry_after)
        raise cost_management.CostManagementError(
            "Azure 费用接口正在限流，请在 {} 秒后重试".format(retry_after),
            status_code=429,
            error_code="429",
            retry_after=retry_after,
        )

    with cost_query_lock(credential_record.id):
        now = time.monotonic()
        cached = cached_cost_overview(credential_record, now)
        if cached is not None and not force_refresh:
            return cached
        retry_after = rate_limit_remaining(credential_record.id, now)
        if retry_after:
            stale = cached_cost_overview(credential_record, now, allow_expired=True)
            if stale is not None:
                return stale_cost_overview(stale, retry_after)
            raise cost_management.CostManagementError(
                "Azure 费用接口正在限流，请在 {} 秒后重试".format(retry_after),
                status_code=429,
                error_code="429",
                retry_after=retry_after,
            )

        credential = azure_credential(credential_record)
        try:
            overview = cost_management.get_cost_overview(
                credential_record.subscription_id,
                credential,
                proxies=account_proxies(credential_record),
            )
        except cost_management.CostManagementError as error:
            if error.status_code != 429:
                raise
            cooldown = max(
                error.retry_after or COST_RATE_LIMIT_COOLDOWN_SECONDS,
                COST_RATE_LIMIT_COOLDOWN_SECONDS,
            )
            with cost_cache_lock:
                cost_rate_limit_cooldowns[credential_record.id] = time.monotonic() + cooldown
            stale = cached_cost_overview(
                credential_record,
                time.monotonic(),
                allow_expired=True,
            )
            if stale is not None:
                return stale_cost_overview(stale, cooldown)
            raise cost_management.CostManagementError(
                "Azure 费用接口正在限流，请在 {} 秒后重试".format(cooldown),
                status_code=429,
                error_code=error.error_code,
                retry_after=cooldown,
            ) from error

        with cost_cache_lock:
            cost_rate_limit_cooldowns.pop(credential_record.id, None)
            cost_cache[credential_record.id] = {
                "signature": cost_cache_signature(credential_record),
                "created_at": time.monotonic(),
                "overview": overview,
            }
        return overview


def validate_uuid(value, label, errors):
    try:
        return str(uuid.UUID(value))
    except (AttributeError, TypeError, ValueError):
        errors.append("{}格式不正确".format(label))
        return value


def credential_form_data(form, require_secret=True, existing=None):
    """解析加/编辑账号表单，判定授权模式。

    两种模式二选一：
    - sp：填 tenant/appId/password 三项（能提取 API 的账号）；
    - user：三项留空，填邮箱+密码登录授权（提不了 API 的账号）。
    编辑时两套都不填表示只改名称/邮箱，沿用原授权方式。
    """
    values = {
        "account": form.get("account", "").strip(),
        "email": form.get("email", "").strip(),
        "azure_password": form.get("azure_password", "") or "",
        "client_id": form.get("client_id", "").strip(),
        "client_secret": form.get("client_secret", "").strip(),
        "tenant_id": form.get("tenant_id", "").strip(),
        "subscription_id": form.get("subscription_id", "").strip(),
        "proxy_id": form.get("proxy_id", "").strip(),
        "auth_type": "sp",
        "keep_existing_auth": False,
    }
    errors = []
    if not values["account"]:
        errors.append("账号名称不能为空")
    elif len(values["account"]) > 120:
        errors.append("账号名称不能超过 120 个字符")
    if values["email"] and (
        len(values["email"]) > 254
        or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", values["email"])
    ):
        errors.append("邮箱格式不正确")

    sp_filled = bool(values["tenant_id"] or values["client_id"]
                     or values["client_secret"])
    user_filled = bool(values["email"] and values["azure_password"].strip())
    if sp_filled:
        values["auth_type"] = "sp"
        if not values["tenant_id"] or not values["client_id"]:
            errors.append(
                "tenant 和 appId 要填全；提不了 API 的账号请把三项留空，"
                "改填邮箱+密码")
        else:
            values["client_id"] = validate_uuid(values["client_id"], "appId", errors)
            values["tenant_id"] = validate_uuid(values["tenant_id"], "tenant", errors)
        # 编辑 sp 账号 password 可留空保留原值；新增或从 user 切过来必须填
        secret_required = require_secret or (
            existing is not None
            and getattr(existing, "auth_type", "sp") != "sp")
        if secret_required and not values["client_secret"]:
            errors.append("password不能为空")
        if len(values["client_secret"]) > 512:
            errors.append("password长度不正确")
    elif user_filled:
        values["auth_type"] = "user"
    elif existing is not None and not values["azure_password"].strip():
        # 只改名称/邮箱：沿用原授权，不重新登录/验证
        values["auth_type"] = getattr(existing, "auth_type", None) or "sp"
        values["keep_existing_auth"] = True
    else:
        errors.append(
            "两种填法选一种：能提取 API 的填 tenant/appId/password 三项；"
            "提不了 API 的填邮箱+密码，三项留空")
    if values["subscription_id"]:
        values["subscription_id"] = validate_uuid(values["subscription_id"], "sub_id", errors)
    if values["proxy_id"]:
        if not values["proxy_id"].isdigit() or Proxy.query.get(int(values["proxy_id"])) is None:
            errors.append("所选代理不存在，请刷新后重新选择")
            values["proxy_id"] = ""
        else:
            values["proxy_id"] = int(values["proxy_id"])
    else:
        values["proxy_id"] = None
    return values, errors

def create_operation_log(credential_record, action, target):
    operation_log = OperationLog(
        credential_id=credential_record.id,
        account=credential_record.account,
        action=action,
        target=target,
        status="排队中",
        detail="任务等待执行",
    )
    db.session.add(operation_log)
    OperationLog.query.filter(
        OperationLog.created_at < datetime.utcnow() - timedelta(days=7)
    ).delete(synchronize_session=False)
    db.session.commit()
    return operation_log.id


def update_operation_log(log_id, status, detail, finished=False):
    operation_log = OperationLog.query.get(log_id)
    if operation_log is None:
        return
    operation_log.status = status
    operation_log.detail = detail[:2000]
    operation_log.finished_at = datetime.utcnow() if finished else None
    db.session.commit()


def task_error_detail(error):
    """返回仅供登录管理员查看的任务原始错误内容。"""
    return str(error) or error.__class__.__name__


def run_operation(log_id, credential_id, operation, args):
    with app.app_context():
        try:
            update_operation_log(log_id, "执行中", "任务正在执行")
            credential_record = Credential.query.get(credential_id)
            if credential_record is None:
                raise RuntimeError("关联的 Azure 管理账户已被删除")
            credential = azure_credential(credential_record)
            success_detail = operation(
                credential_record.subscription_id, credential, *args,
                proxies=account_proxies(credential_record),
            )
        except Exception as error:
            app.logger.exception("任务日志 %s 执行失败", log_id)
            update_operation_log(
                log_id,
                "失败",
                task_error_detail(error),
                finished=True,
            )
        else:
            clear_vm_cache(credential_id)
            update_operation_log(log_id, "成功", success_detail or "操作已完成", finished=True)
        finally:
            db.session.remove()


def queue_operation(credential_record, action, target, operation, args):
    clear_vm_cache(credential_record.id)
    log_id = create_operation_log(credential_record, action, target)
    try:
        task_executor.submit(run_operation, log_id, credential_record.id, operation, args)
    except Exception as error:
        public_message = friendly_error_message(
            error,
            context="任务日志 {} 入队失败".format(log_id),
        )
        update_operation_log(
            log_id,
            "失败",
            task_error_detail(error),
            finished=True,
        )
        raise ErrorReferenceException(public_message) from error
    return log_id


ROOT_LOGIN_UNSUPPORTED_MESSAGE = (
    "自定义脚本格式无法与 root 登录脚本合并：只支持 shell 脚本或 #cloud-config，"
    "请改用这两种格式后再创建"
)


def root_login_script(password):
    """Shell snippet (no shebang/exit) enabling root SSH password login.

    The password travels base64-encoded so no shell quoting can break it.
    Every step is best-effort so a failure never blocks boot or the
    user's own custom script.
    """
    credential = base64.b64encode(
        "root:{}".format(password).encode("utf-8")
    ).decode("ascii")
    return (
        "# azure-manager: enable root SSH login (password same as azureuser)\n"
        "printf '%s' '{credential}' | base64 -d | chpasswd 2>/dev/null || true\n"
        "mkdir -p /etc/ssh/sshd_config.d 2>/dev/null || true\n"
        "printf '%s\\n' 'PermitRootLogin yes' 'PasswordAuthentication yes' "
        "> /etc/ssh/sshd_config.d/00-azure-manager-root-login.conf 2>/dev/null || true\n"
        "if [ -f /etc/ssh/sshd_config ] && "
        "! grep -qs '^Include /etc/ssh/sshd_config.d/' /etc/ssh/sshd_config; then "
        "sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config "
        "2>/dev/null || true; fi\n"
        "systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null "
        "|| service ssh restart 2>/dev/null || service sshd restart 2>/dev/null || true\n"
    ).format(credential=credential)


def _merge_cloud_config(text, command):
    item = "'{}'".format(command)
    lines = text.split("\n")
    for index, line in enumerate(lines):
        match = re.match(r"^runcmd[ \t]*:(.*)$", line)
        if not match:
            continue
        rest = match.group(1).strip()
        if rest.startswith("["):
            inner = rest[1:].strip()
            if inner.startswith("]"):
                lines[index] = "runcmd: [{}]".format(item)
            else:
                lines[index] = "runcmd: [{}, {}".format(item, rest[1:].lstrip())
            return "\n".join(lines)
        if rest and not rest.startswith("#"):
            raise ValueError(ROOT_LOGIN_UNSUPPORTED_MESSAGE)
        indent = "  "
        for following in lines[index + 1:]:
            if not following.strip() or following.lstrip().startswith("#"):
                continue
            item_match = re.match(r"^(\s*)-\s", following)
            if item_match:
                indent = item_match.group(1)
            elif following[:1] in (" ", "\t"):
                raise ValueError(ROOT_LOGIN_UNSUPPORTED_MESSAGE)
            break
        lines.insert(index + 1, "{}- {}".format(indent, item))
        return "\n".join(lines)
    if not text.endswith("\n"):
        text += "\n"
    return text + "runcmd:\n  - {}\n".format(item)


def merge_root_login_custom_data(custom, password):
    """Return base64 customdata that also enables root SSH login.

    ``custom`` is the user's base64 custom script (may be empty).
    Shell scripts and #cloud-config are merged; anything else raises
    ValueError so the user script is never silently dropped.
    """
    script = root_login_script(password)
    if not custom:
        merged = "#!/bin/sh\n" + script
    else:
        try:
            decoded = base64.b64decode(custom, validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("自定义脚本不是有效的 Base64 内容")
        try:
            text = decoded.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError(ROOT_LOGIN_UNSUPPORTED_MESSAGE)
        stripped = text.lstrip("\ufeff \t\r\n")
        if re.match(r"#cloud-config(?![\w-])", stripped):
            command = "echo {} | base64 -d | sh".format(
                base64.b64encode(script.encode("utf-8")).decode("ascii")
            )
            merged = _merge_cloud_config(text, command)
        elif stripped.startswith("#!"):
            first_line, _, body = stripped.partition("\n")
            tokens = first_line[2:].strip().split()
            if tokens and tokens[0].endswith("/env"):
                tokens = tokens[1:]
                while tokens and tokens[0].startswith("-"):
                    tokens = tokens[1:]
            interpreter = tokens[0].rsplit("/", 1)[-1] if tokens else ""
            flags = "".join(
                token[1:] for token in tokens[1:] if token.startswith("-")
            )
            if interpreter not in ("sh", "bash", "dash") or set(flags) - set("exu"):
                raise ValueError(ROOT_LOGIN_UNSUPPORTED_MESSAGE)
            if flags:
                body = "( set -{};\n{}\n)\n".format(flags, body.rstrip("\n"))
            merged = "#!/bin/sh\n" + script + "# user custom script\n" + body
        elif stripped.startswith("#") or re.search(
            r"(?im)^(mime-version|content-type)\s*:", stripped[:512]
        ):
            raise ValueError(ROOT_LOGIN_UNSUPPORTED_MESSAGE)
        else:
            merged = "#!/bin/sh\n" + script + "# user custom script\n" + text
    encoded = merged.encode("utf-8")
    if len(encoded) > 65535:
        raise ValueError("自定义脚本与 root 登录脚本合并后超过 64 KB，请精简自定义脚本")
    return base64.b64encode(encoded).decode("ascii")


def create_vm_operation(subscription_id, credential, name, location, username, password, size, os_name, custom, disk, ipv6=False, proxies=None):
    is_windows = function.is_windows_image(os_name)
    if not is_windows:
        # Merge first so an unsupported custom script fails before any
        # Azure resource is created.
        custom = merge_root_login_custom_data(custom, password)
    function.create_resource_group(subscription_id, credential, name, location, proxies=proxies)
    public_ip = function.create_or_update_vm(
        subscription_id,
        credential,
        name,
        location,
        username,
        password,
        size,
        os_name,
        custom,
        disk,
        proxies=proxies,
        ipv6=ipv6,
    )
    if is_windows:
        detail = "VM 登录凭据：用户名 {}，密码 {}".format(username, password)
    else:
        detail = "VM 登录凭据：用户名 {}，密码 {}（root 密码相同，可直接 root 登录）".format(
            username, password
        )
    if isinstance(public_ip, dict):
        lines = []
        if isinstance(public_ip.get("ipv4"), str) and public_ip["ipv4"]:
            lines.append("公网 IPv4：{}".format(public_ip["ipv4"]))
        if isinstance(public_ip.get("ipv6"), str) and public_ip["ipv6"]:
            lines.append("公网 IPv6：{}".format(public_ip["ipv6"]))
        if lines:
            detail = "\n".join(lines + [detail])
    elif isinstance(public_ip, str) and public_ip:
        detail = "公网 IP：{}\n{}".format(public_ip, detail)
    return detail


def generate_vm_credentials():
    username = "azureuser"
    password = "Aa1!" + "".join(secrets.choice(VM_PASSWORD_ALPHABET) for _ in range(24))
    return username, password


def build_vm_names(base_name, count):
    if count == 1:
        return [base_name]
    return ["{}-{}".format(base_name, index) for index in range(1, count + 1)]


def validate_vm_name(name, os_name):
    max_length = 15 if function.is_windows_image(os_name) else 64
    return (
        len(name) <= max_length
        and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]*", name) is not None
        and not name.endswith("-")
    )


def vm_form_data(form, credential_record=None):
    values = {
        "tag": form.get("tag", "").strip(),
        "location": form.get("location", ""),
        "size": form.get("size", ""),
        "count": form.get("count", "1"),
        "os": form.get("os", ""),
        "custom": form.get("custom", "").strip(),
        "disk": form.get("disk", ""),
        "ipv6": form.get("ipv6", "no"),
    }
    errors = []
    try:
        count = int(values["count"])
    except (TypeError, ValueError):
        count = 0
    if count not in range(1, 6):
        errors.append("创建数量必须在 1 到 5 之间")
    if not values["tag"]:
        values["tag"] = "vm" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(6))
    names = build_vm_names(values["tag"], count) if count else []
    if not names or any(not validate_vm_name(name, values["os"]) for name in names):
        errors.append("VM 名称必须以字母开头，只能包含字母、数字和连字符，并符合系统长度限制")
    allowed_locations = (
        credential_record.get_allowed_locations()
        if credential_record is not None else []
    )
    if allowed_locations:
        if values["location"] not in allowed_locations:
            errors.append(
                "所选地区不在该账号可用地区名单内，可用地区：{}".format(
                    "、".join(location_display(code) for code in allowed_locations)
                )
            )
    elif values["location"] not in LOCATION_LABELS:
        errors.append("位置选项无效")
    if values["size"] not in dict(VM_SIZES):
        errors.append("机型选项无效")
    if values["os"] not in function.IMAGES:
        errors.append("系统镜像选项无效")
    elif not function.is_size_image_compatible(values["size"], values["os"]):
        errors.append("所选机型与镜像架构不兼容")
    try:
        disk = int(values["disk"])
    except (TypeError, ValueError):
        disk = 0
    if disk not in DISK_SIZES:
        errors.append("系统磁盘大小无效")
    if values["ipv6"] not in ("yes", "no"):
        errors.append("IPv6 选项无效")
    validate_base64_script(values["custom"], errors, "自定义脚本")
    if (
        values["custom"]
        and values["os"] in function.IMAGES
        and not function.is_windows_image(values["os"])
        and not errors
    ):
        try:
            merge_root_login_custom_data(values["custom"], "Aa1!" + "x" * 24)
        except ValueError as error:
            errors.append(str(error))
    values["count"] = count
    values["disk"] = disk
    values["ipv6"] = values["ipv6"] == "yes"
    values["names"] = names
    return values, errors


def validate_base64_script(value, errors, label):
    if not value:
        return
    try:
        decoded = base64.b64decode(value, validate=True)
        if len(decoded) > 65535:
            errors.append("{}解码后不能超过 64 KB".format(label))
    except (binascii.Error, ValueError):
        errors.append("{}不是有效的 Base64 内容".format(label))


def validate_vm_target(form):
    resource_group = form.get("resource_group", "").strip()
    vm_name = form.get("vm_name", "").strip()
    if not RESOURCE_GROUP_PATTERN.fullmatch(resource_group) or not vm_name or len(vm_name) > 64:
        abort(400)
    return resource_group, vm_name


def create_vm_template(credential_record, values=None, errors=None):
    if values is None:
        values = {"custom": current_user.get_default_vm_script()}
    if not values.get("location"):
        values = dict(values)
        values["location"] = default_location_for(
            credential_record.get_allowed_locations()
        )
    return render_template(
        "createvm.html",
        credential=credential_record,
        values=values,
        errors=errors or [],
        locations=location_options_for(credential_record),
        sizes=VM_SIZES,
        images=function.IMAGES,
        disk_sizes=DISK_SIZES,
    )


def page_number(value):
    try:
        return max(1, int(value or 1))
    except (TypeError, ValueError):
        return 1


def parse_page_size(value, default):
    try:
        page_size = int(value or default)
    except (TypeError, ValueError):
        return default
    return page_size if page_size in PAGE_SIZE_OPTIONS else default


def user_vm_cache_days():
    cache_days = getattr(current_user, "vm_cache_days", DEFAULT_VM_CACHE_DAYS)
    if MIN_VM_CACHE_DAYS <= cache_days <= MAX_VM_CACHE_DAYS:
        return cache_days
    return DEFAULT_VM_CACHE_DAYS


def account_values(credential_record=None):
    if credential_record is None:
        return {}
    is_user = getattr(credential_record, "auth_type", None) == "user"
    return {
        "account": credential_record.account,
        "email": credential_record.email or "",
        # 登录授权账号的 client_id 存的是邮箱、tenant 是解析出的 tid，
        # 编辑弹窗里三项留空（账号密码也不回显），只改名称/邮箱即可保存
        "client_id": "" if is_user else credential_record.client_id,
        "tenant_id": "" if is_user else credential_record.tenant_id,
        "subscription_id": credential_record.subscription_id,
        "proxy_id": credential_record.proxy_id or "",
        "auth_type": credential_record.auth_type or "sp",
    }


def account_modal_state(mode, page, page_size, credential_record=None, values=None, errors=None):
    return {
        "mode": mode,
        "page": page,
        "page_size": page_size,
        "credential_id": credential_record.id if credential_record else None,
        "action": url_for(
            "account_edit" if credential_record else "account_add",
            **({"credential_id": credential_record.id} if credential_record else {}),
        ),
        "values": values if values is not None else account_values(credential_record),
        "errors": errors or [],
    }


def render_account_index(page=1, modal_state=None, status_code=200, page_size=ACCOUNT_PAGE_SIZE):
    pagination = Credential.query.order_by(Credential.id).paginate(
        page=page,
        per_page=page_size,
        error_out=False,
    )
    if pagination.pages and page > pagination.pages:
        pagination = Credential.query.order_by(Credential.id).paginate(
            page=pagination.pages,
            per_page=page_size,
            error_out=False,
        )
    return render_template(
        "index.html",
        pagination=pagination,
        proxies=Proxy.query.order_by(Proxy.name).all(),
        account_modal=modal_state,
        page_size_options=PAGE_SIZE_OPTIONS,
        selected_page_size=page_size,
    ), status_code


def login_client_ip():
    return (request.remote_addr or "未知").strip()[:45]


def _login_attempt_state(states, key, now, window_seconds):
    state = states.get(key)
    if state is None:
        if len(states) >= LOGIN_ATTEMPT_MAX_KEYS:
            stale_keys = [
                state_key
                for state_key, existing_state in states.items()
                if existing_state["locked_until"] <= now
                and not any(
                    now - timestamp < window_seconds
                    for timestamp in existing_state["failures"]
                )
            ]
            for stale_key in stale_keys:
                states.pop(stale_key, None)
            while len(states) >= LOGIN_ATTEMPT_MAX_KEYS:
                states.pop(next(iter(states)))
        state = {"failures": [], "locked_until": 0}
        states[key] = state
    state["failures"] = [
        timestamp
        for timestamp in state["failures"]
        if now - timestamp < window_seconds
    ]
    if state["locked_until"] <= now:
        state["locked_until"] = 0
    return state


def login_retry_after(ip_address, account_key, now=None):
    current_time = time.monotonic() if now is None else now
    retry_after = 0
    with login_attempts_lock:
        ip_state = _login_attempt_state(
            login_ip_attempts,
            ip_address,
            current_time,
            LOGIN_IP_WINDOW_SECONDS,
        )
        retry_after = max(retry_after, ceil(ip_state["locked_until"] - current_time))
        if account_key:
            account_state = _login_attempt_state(
                login_account_attempts,
                account_key,
                current_time,
                LOGIN_ACCOUNT_WINDOW_SECONDS,
            )
            retry_after = max(
                retry_after,
                ceil(account_state["locked_until"] - current_time),
            )
    return max(0, retry_after)


def register_login_failure(ip_address, account_key, now=None):
    current_time = time.monotonic() if now is None else now
    retry_after = 0
    with login_attempts_lock:
        ip_state = _login_attempt_state(
            login_ip_attempts,
            ip_address,
            current_time,
            LOGIN_IP_WINDOW_SECONDS,
        )
        ip_state["failures"].append(current_time)
        if len(ip_state["failures"]) >= LOGIN_IP_FAILURE_LIMIT:
            ip_state["locked_until"] = current_time + LOGIN_LOCK_SECONDS
        retry_after = max(retry_after, ceil(ip_state["locked_until"] - current_time))

        if account_key:
            account_state = _login_attempt_state(
                login_account_attempts,
                account_key,
                current_time,
                LOGIN_ACCOUNT_WINDOW_SECONDS,
            )
            account_state["failures"].append(current_time)
            if len(account_state["failures"]) >= LOGIN_ACCOUNT_FAILURE_LIMIT:
                account_state["locked_until"] = current_time + LOGIN_LOCK_SECONDS
            retry_after = max(
                retry_after,
                ceil(account_state["locked_until"] - current_time),
            )
    return max(0, retry_after)


def clear_login_failures(ip_address, account_key):
    with login_attempts_lock:
        login_ip_attempts.pop(ip_address, None)
        if account_key:
            login_account_attempts.pop(account_key, None)


def record_login_audit(username, ip_address, status, detail):
    try:
        db.session.add(LoginAudit(
            username=(username or "未填写")[:120],
            ip_address=ip_address[:45],
            status=status[:20],
            detail=detail[:120],
            user_agent=request.headers.get("User-Agent", "未知")[:255],
        ))
        db.session.commit()
        overflow_ids = [
            audit_id
            for audit_id, in (
                LoginAudit.query
                .with_entities(LoginAudit.id)
                .order_by(LoginAudit.id.desc())
                .offset(LOGIN_AUDIT_MAX_RECORDS)
                .all()
            )
        ]
        if overflow_ids:
            LoginAudit.query.filter(LoginAudit.id.in_(overflow_ids)).delete(
                synchronize_session=False
            )
            db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception("写入登录审计失败")


def locked_login_response(retry_after):
    minutes = max(1, ceil(retry_after / 60))
    flash("登录尝试过多，请在 {} 分钟后重试".format(minutes))
    response = app.make_response((render_template("login.html"), 429))
    response.headers["Retry-After"] = str(retry_after)
    return response


@app.cli.command()
@click.option("--drop", is_flag=True, help="Create after drop.")
def initdb(drop):
    """Initialize the database."""
    if drop:
        db.drop_all()
    db.create_all()
    click.echo("Initialized database.")


@app.cli.command()
@click.argument("username")
@click.argument("password")
def admin(username, password):
    """Create or update the administrator."""
    user = User.query.first()
    if user is None:
        user = User(username=username)
        db.session.add(user)
    else:
        user.username = username
    user.set_password(password)
    db.session.commit()
    click.echo("Done.")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.first()
        ip_address = login_client_ip()
        account_key = user.username if user is not None and username == user.username else None
        retry_after = login_retry_after(ip_address, account_key)
        if retry_after:
            record_login_audit(username, ip_address, "已拦截", "登录尝试过多")
            return locked_login_response(retry_after)
        if account_key and user.validate_password(password):
            clear_login_failures(ip_address, account_key)
            record_login_audit(username, ip_address, "成功", "登录成功")
            session.clear()
            login_user(user)
            session.permanent = True
            flash("登录成功")
            return redirect(url_for("index"))
        retry_after = register_login_failure(ip_address, account_key)
        record_login_audit(username, ip_address, "失败", "用户名或密码错误")
        if retry_after:
            return locked_login_response(retry_after)
        flash("用户名或密码错误")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    session.clear()
    flash("已退出登录")
    return redirect(url_for("login"))


@app.route("/settings", methods=["GET", "POST"])
@login_required
def system_settings():
    values = {
        "username": current_user.username or "",
        "timezone": user_timezone_name(current_user),
        "vm_cache_days": user_vm_cache_days(),
        "default_vm_script": current_user.get_default_vm_script(),
    }
    errors = {"general": [], "account": []}
    valid_sections = {"general", "account", "audit"}
    active_section = (
        request.form.get("section", "")
        if request.method == "POST"
        else request.args.get("tab", "general")
    )
    if active_section not in valid_sections:
        active_section = "general"
    if request.method == "POST":
        if active_section == "general":
            values["timezone"] = request.form.get("timezone", "").strip()
            values["vm_cache_days"] = request.form.get(
                "vm_cache_days", str(values["vm_cache_days"])
            ).strip()
            values["default_vm_script"] = request.form.get(
                "default_vm_script", values["default_vm_script"]
            ).strip()
            if values["timezone"] not in dict(TIMEZONE_OPTIONS):
                errors["general"].append("时区选项无效")
            try:
                cache_days = int(values["vm_cache_days"])
            except (TypeError, ValueError):
                cache_days = 0
            if not MIN_VM_CACHE_DAYS <= cache_days <= MAX_VM_CACHE_DAYS:
                errors["general"].append(
                    "VM 列表缓存时间必须在 {} 到 {} 天之间".format(
                        MIN_VM_CACHE_DAYS,
                        MAX_VM_CACHE_DAYS,
                    )
                )
            validate_base64_script(
                values["default_vm_script"],
                errors["general"],
                "默认 VM 脚本",
            )
            if not errors["general"]:
                current_user.timezone = values["timezone"]
                current_user.vm_cache_days = cache_days
                current_user.set_default_vm_script(values["default_vm_script"])
                db.session.commit()
                flash("常规设置已更新")
                return redirect(url_for("system_settings", tab="general"))
        elif active_section == "account":
            values["username"] = request.form.get("username", "").strip()
            current_password = request.form.get("current_password", "")
            new_password = request.form.get("new_password", "")
            password_confirmation = request.form.get("password_confirmation", "")
            username_changed = values["username"] != current_user.username
            password_changed = bool(new_password or password_confirmation)

            if not values["username"]:
                errors["account"].append("登录账号名不能为空")
            elif len(values["username"]) > 20:
                errors["account"].append("登录账号名不能超过 20 个字符")
            elif User.query.filter(
                User.username == values["username"],
                User.id != current_user.id,
            ).first() is not None:
                errors["account"].append("登录账号名已存在")
            if username_changed or password_changed:
                if not current_password or not current_user.validate_password(current_password):
                    errors["account"].append("当前密码不正确")
            if password_changed:
                if len(new_password) < 8:
                    errors["account"].append("新密码不能少于 8 个字符")
                if new_password != password_confirmation:
                    errors["account"].append("两次输入的新密码不一致")

            if not errors["account"]:
                current_user.username = values["username"]
                if password_changed:
                    current_user.set_password(new_password)
                db.session.commit()
                flash("账号安全设置已更新")
                return redirect(url_for("system_settings", tab="account"))
        else:
            errors["account"].append("设置类型无效，请刷新页面后重试")

    audit_page = page_number(request.args.get("audit_page"))
    audit_pagination = LoginAudit.query.order_by(LoginAudit.id.desc()).paginate(
        page=audit_page,
        per_page=ACCOUNT_PAGE_SIZE,
        error_out=False,
    )
    return render_template(
        "settings.html",
        values=values,
        errors=errors,
        active_tab=active_section,
        timezone_options=TIMEZONE_OPTIONS,
        audit_pagination=audit_pagination,
    )



def proxy_form_data(form, proxy_record=None):
    values = {
        "name": form.get("name", "").strip(),
        "scheme": form.get("scheme", "http").strip().lower(),
        "host": proxy_support.normalize_host(form.get("host", "")),
        "port": form.get("port", "").strip(),
        "username": form.get("username", "").strip(),
        "password": form.get("password", ""),
        "clear_password": form.get("clear_password") == "1",
    }
    errors = []
    if not values["name"]:
        errors.append("代理名称不能为空")
    elif len(values["name"]) > 80:
        errors.append("代理名称不能超过 80 个字符")
    else:
        duplicate = Proxy.query.filter_by(name=values["name"]).first()
        if duplicate is not None and (proxy_record is None or duplicate.id != proxy_record.id):
            errors.append("代理名称已存在，请换一个名称")
    if values["scheme"] not in proxy_support.PROXY_SCHEMES:
        errors.append("代理协议无效")
    if not proxy_support.validate_host(values["host"]):
        errors.append("代理主机/IP 格式不正确")
    try:
        port = int(values["port"])
    except (TypeError, ValueError):
        port = 0
    if not 1 <= port <= 65535:
        errors.append("代理端口必须是 1 到 65535 之间的数字")
    values["port"] = port
    if len(values["username"]) > 120:
        errors.append("代理用户名不能超过 120 个字符")
    if len(values["password"]) > 256:
        errors.append("代理密码不能超过 256 个字符")
    return values, errors


def apply_proxy_values(proxy_record, values):
    proxy_record.name = values["name"]
    proxy_record.scheme = values["scheme"]
    proxy_record.host = values["host"]
    proxy_record.port = values["port"]
    proxy_record.username = values["username"] or None
    if values["clear_password"]:
        proxy_record.set_password("")
    elif values["password"]:
        proxy_record.set_password(values["password"])


def render_proxy_index(modal_state=None, status_code=200):
    return render_template(
        "proxies.html",
        proxies=Proxy.query.order_by(Proxy.name).all(),
        proxy_modal=modal_state,
        proxy_schemes=proxy_support.PROXY_SCHEMES,
    ), status_code


def proxy_modal_state(mode, proxy_record=None, values=None, errors=None):
    if values is None:
        values = {}
        if proxy_record is not None:
            values = {
                "name": proxy_record.name,
                "scheme": proxy_record.scheme,
                "host": proxy_record.host,
                "port": proxy_record.port,
                "username": proxy_record.username or "",
            }
    return {
        "mode": mode,
        "proxy_id": proxy_record.id if proxy_record else None,
        "action": url_for(
            "proxy_edit" if proxy_record else "proxy_add",
            **({"proxy_id": proxy_record.id} if proxy_record else {}),
        ),
        "values": values,
        "errors": errors or [],
        "has_password": bool(proxy_record and proxy_record.password),
    }


@app.route("/proxies")
@login_required
def proxy_index():
    modal_state = None
    modal_mode = request.args.get("modal", "")
    if modal_mode == "add":
        modal_state = proxy_modal_state("add")
    elif modal_mode == "edit":
        proxy_id = request.args.get("proxy_id", "")
        if proxy_id.isdigit():
            modal_state = proxy_modal_state(
                "edit", Proxy.query.get_or_404(int(proxy_id))
            )
    return render_proxy_index(modal_state)


@app.route("/proxies/add", methods=["GET", "POST"])
@login_required
def proxy_add():
    if request.method == "GET":
        return redirect(url_for("proxy_index", modal="add"))
    values, errors = proxy_form_data(request.form)
    if errors:
        return render_proxy_index(proxy_modal_state("add", values=values, errors=errors))
    proxy_record = Proxy()
    apply_proxy_values(proxy_record, values)
    db.session.add(proxy_record)
    db.session.commit()
    flash("代理已添加")
    return redirect(url_for("proxy_index"))


@app.route("/proxies/<int:proxy_id>/edit", methods=["GET", "POST"])
@login_required
def proxy_edit(proxy_id):
    proxy_record = Proxy.query.get_or_404(proxy_id)
    if request.method == "GET":
        return redirect(url_for("proxy_index", modal="edit", proxy_id=proxy_id))
    values, errors = proxy_form_data(request.form, proxy_record)
    if errors:
        return render_proxy_index(
            proxy_modal_state("edit", proxy_record, values=values, errors=errors)
        )
    apply_proxy_values(proxy_record, values)
    proxy_record.updated_at = datetime.utcnow()
    db.session.commit()
    clear_proxy_user_caches(proxy_record.id)
    flash("代理已更新")
    return redirect(url_for("proxy_index"))


@app.route("/proxies/<int:proxy_id>/delete", methods=["POST"])
@login_required
def proxy_delete(proxy_id):
    proxy_record = Proxy.query.get_or_404(proxy_id)
    in_use = Credential.query.filter_by(proxy_id=proxy_id).count()
    if in_use:
        flash(
            "代理「{}」正在被 {} 个 Azure 账号使用，请先把这些账号切换为直连或其它代理，再删除".format(
                proxy_record.name, in_use
            )
        )
        return redirect(url_for("proxy_index"))
    db.session.delete(proxy_record)
    db.session.commit()
    flash("代理已删除")
    return redirect(url_for("proxy_index"))


@app.route("/proxies/<int:proxy_id>/test", methods=["POST"])
@login_required
def proxy_test(proxy_id):
    proxy_record = Proxy.query.get_or_404(proxy_id)
    result = proxy_support.test_proxy(proxy_record.url())
    proxy_record.last_test_ok = result["ok"]
    proxy_record.last_test_exit_ip = result["exit_ip"]
    proxy_record.last_test_elapsed_ms = result["elapsed_ms"]
    proxy_record.last_test_message = result["message"]
    proxy_record.last_test_at = datetime.utcnow()
    db.session.commit()
    if result["ok"]:
        flash("代理「{}」测试成功，出口 IP {}，耗时 {} ms".format(
            proxy_record.name, result["exit_ip"], result["elapsed_ms"]
        ))
    else:
        flash("代理「{}」测试失败：{}".format(proxy_record.name, result["message"]))
    return redirect(url_for("proxy_index"))


@app.route("/")
@login_required
def index():
    page = page_number(request.args.get("page"))
    page_size = parse_page_size(request.args.get("per_page"), ACCOUNT_PAGE_SIZE)
    modal_state = None
    modal_mode = request.args.get("modal", "")
    if modal_mode == "add":
        modal_state = account_modal_state("add", page, page_size)
    elif modal_mode == "edit":
        credential_id = request.args.get("credential_id", "")
        if credential_id.isdigit():
            credential_record = Credential.query.get_or_404(int(credential_id))
            modal_state = account_modal_state("edit", page, page_size, credential_record)
    return render_account_index(page, modal_state, page_size=page_size)


def resolve_missing_subscription(values, credential, proxies):
    """sub_id 留空时用三项凭据自动查询并填回 values。"""
    if not values["subscription_id"]:
        values["subscription_id"] = function.resolve_subscription_id(
            credential, proxies=proxies
        )


@app.route("/account/add", methods=["GET", "POST"])
@login_required
def account_add():
    if request.method == "GET":
        return redirect(url_for(
            "index",
            modal="add",
            page=page_number(request.args.get("page")),
            per_page=parse_page_size(request.args.get("per_page"), ACCOUNT_PAGE_SIZE),
        ))
    values, errors = credential_form_data(request.form)
    allowed_locations = None
    location_note = ""
    subscription_state = None
    state_note = ""
    # user 模式登录后要保存的字段（账号密码本身绝不落库）
    stored_client_id = values["client_id"]
    stored_tenant_id = values["tenant_id"]
    stored_secret = values["client_secret"]
    if not errors:
        try:
            proxy_record = selected_proxy(values["proxy_id"])
            proxies = proxies_for_proxy(proxy_record)
            if values["auth_type"] == "user":
                flow = function.device_code_start(proxies=proxies)
                key = uuid.uuid4().hex
                _mfa_add_flows[key] = {"device_code": flow["device_code"], "account": values["account"], "email": values["email"], "proxy_id": values["proxy_id"]}
                return render_template("mfa_add.html", flow=flow, key=key)
                if login is not None:
                    stored_client_id = values["email"]
                    stored_tenant_id = login.get("tenant_id") or "organizations"
                    stored_secret = login["refresh_token"]
                    credential = function.create_user_credential_object(
                        stored_tenant_id, stored_secret, proxies=proxies
                    )
            else:
                credential = function.create_credential_object(
                    values["tenant_id"], values["client_id"], values["client_secret"],
                    proxies=proxies,
                )
            if not errors:
                resolve_missing_subscription(values, credential, proxies)
                function.validate_credential(
                    values["subscription_id"], credential, proxies=proxies,
                )
                allowed_locations, location_note = query_allowed_locations(
                    values["subscription_id"], credential, proxies,
                )
                subscription_state, state_note = query_subscription_state(
                    values["subscription_id"], credential, proxies,
                )
        except function.SubscriptionLookupError as error:
            errors.append(str(error))
        except Exception as error:
            errors.append(friendly_error_message(error, context="验证 Azure 管理账户失败"))
    page = page_number(request.form.get("page"))
    page_size = parse_page_size(request.form.get("per_page"), ACCOUNT_PAGE_SIZE)
    if errors:
        values.pop("azure_password", None)
        modal_state = account_modal_state(
            "add", page, page_size, values=values, errors=errors
        )
        return render_account_index(page, modal_state, page_size=page_size)
    credential_record = Credential(
        account=values["account"],
        email=values["email"] or None,
        client_id=stored_client_id,
        tenant_id=stored_tenant_id,
        subscription_id=values["subscription_id"],
        proxy_id=values["proxy_id"],
        auth_type=values["auth_type"],
    )
    credential_record.set_client_secret(stored_secret)
    credential_record.set_allowed_locations(allowed_locations)
    if subscription_state:
        credential_record.subscription_state = subscription_state
        credential_record.subscription_state_checked_at = datetime.utcnow()
    db.session.add(credential_record)
    db.session.commit()
    last_page = max(1, (Credential.query.count() + page_size - 1) // page_size)
    flash("管理账户已添加。{}{}".format(
        location_note, " " + state_note if state_note else ""))
    return redirect(url_for("index", page=last_page, per_page=page_size))



_device_flows = {}


_mfa_add_flows = {}

@app.route("/account/mfa-add", methods=["GET", "POST"])
@login_required
def account_mfa_add():
    if request.method == "POST" and request.form.get("step") == "start":
        account = request.form.get("account", "").strip()
        email = request.form.get("email", "").strip()
        if not account or not email:
            flash("账号名称和邮箱都要填"); return render_template("mfa_add.html", flow=None)
        try:
            flow = function.device_code_start()
        except Exception as error:
            flash(str(error)); return render_template("mfa_add.html", flow=None)
        key = uuid.uuid4().hex
        _mfa_add_flows[key] = {"device_code": flow["device_code"], "account": account, "email": email}
        return render_template("mfa_add.html", flow=flow, key=key)
    return render_template("mfa_add.html", flow=None)

@app.route("/account/mfa-add/poll")
@login_required
def account_mfa_add_poll():
    key = request.args.get("key", "")
    pending = _mfa_add_flows.get(key)
    if not pending:
        return jsonify(status="error", message="授权已过期，请重新开始")
    result = function.device_code_poll(pending["device_code"], proxies=proxies_for_proxy(selected_proxy(pending.get("proxy_id"))))
    if result.get("status") == "ok":
        if not result.get("refresh_token"):
            return jsonify(status="error", message="微软没有返回授权，请重试")
        tenant = result.get("tenant_id") or "organizations"
        credential = function.create_user_credential_object(tenant, result["refresh_token"], proxies=proxies_for_proxy(selected_proxy(pending.get("proxy_id"))))
        try:
            subscription_id = function.resolve_subscription_id(credential)
            function.validate_credential(subscription_id, credential)
            allowed, _note = query_allowed_locations(subscription_id, credential, None)
            state, _snote = query_subscription_state(subscription_id, credential, None)
        except Exception as error:
            return jsonify(status="error", message=friendly_error_message(error, context="验证账号失败"))
        record = Credential(account=pending["account"], email=pending["email"],
                            client_id=pending["email"], tenant_id=tenant,
                            subscription_id=subscription_id, proxy_id=pending.get("proxy_id"), auth_type="user")
        record.set_client_secret(result["refresh_token"])
        record.set_allowed_locations(allowed)
        if state:
            record.subscription_state = state
            record.subscription_state_checked_at = datetime.utcnow()
        db.session.add(record); db.session.commit()
        _mfa_add_flows.pop(key, None)
    return jsonify(result)

@app.route("/account/<int:credential_id>/mfa", methods=["GET", "POST"])
@login_required
def account_mfa(credential_id):
    record = Credential.query.get_or_404(credential_id)
    proxies = account_proxies(record)
    if request.method == "POST":
        try:
            flow = function.device_code_start(proxies=proxies)
        except Exception as error:
            flash(str(error)); return redirect(url_for("index"))
        _device_flows[credential_id] = flow["device_code"]
        return render_template("mfa.html", record=record, flow=flow)
    return render_template("mfa.html", record=record, flow=None)

@app.route("/account/<int:credential_id>/mfa/poll")
@login_required
def account_mfa_poll(credential_id):
    record = Credential.query.get_or_404(credential_id)
    code = _device_flows.get(credential_id)
    if not code:
        return jsonify(status="error", message="授权已过期，请重新开始")
    result = function.device_code_poll(code, proxies=account_proxies(record))
    if result.get("status") == "ok":
        if not result.get("refresh_token"):
            return jsonify(status="error", message="微软没有返回授权，请重试")
        record.auth_type = "user"
        if result.get("tenant_id"):
            record.tenant_id = result["tenant_id"]
        record.set_client_secret(result["refresh_token"])
        db.session.commit()
        _device_flows.pop(credential_id, None)
        clear_vm_cache(credential_id)
    return jsonify(result)

@app.route("/account/<int:credential_id>/edit", methods=["GET", "POST"])
@login_required
def account_edit(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    page = page_number(request.values.get("page"))
    page_size = parse_page_size(request.values.get("per_page"), ACCOUNT_PAGE_SIZE)
    if request.method == "GET":
        return redirect(url_for(
            "index",
            modal="edit",
            credential_id=credential_id,
            page=page,
            per_page=page_size,
        ))
    values, errors = credential_form_data(
        request.form, require_secret=False, existing=credential_record
    )
    existing_auth = getattr(credential_record, "auth_type", None) or "sp"
    keep_auth = values.get("keep_existing_auth", False)
    # 将要保存的字段，默认沿用原值
    stored_client_id = credential_record.client_id
    stored_tenant_id = credential_record.tenant_id
    stored_secret = None  # None 表示不换密钥/refresh token
    if values["auth_type"] == "sp" and not keep_auth:
        stored_client_id = values["client_id"]
        stored_tenant_id = values["tenant_id"]
        if values["client_secret"]:
            stored_secret = values["client_secret"]
    credentials_changed = (
        values["auth_type"] != existing_auth
        or bool(values["azure_password"].strip())
        or stored_client_id != credential_record.client_id
        or stored_tenant_id != credential_record.tenant_id
        or (bool(values["subscription_id"])
            and values["subscription_id"] != credential_record.subscription_id)
        or values["proxy_id"] != credential_record.proxy_id
        or stored_secret is not None
        or credential_record.allowed_locations is None
    )
    allowed_locations = None
    location_note = ""
    subscription_state = None
    state_note = ""
    if not errors and not credentials_changed:
        # 只改账号名称/邮箱：不重新验证 Azure，sub_id 保持原值
        values["subscription_id"] = credential_record.subscription_id
        if existing_auth == "user" and values["email"]:
            stored_client_id = values["email"]
    if not errors and credentials_changed:
        try:
            proxy_record = selected_proxy(values["proxy_id"])
            proxies = proxies_for_proxy(proxy_record)
            credential = None
            if values["auth_type"] == "user" and values["azure_password"].strip():
                try:
                    login = function.password_login(
                        values["email"], values["azure_password"], proxies=proxies
                    )
                except RuntimeError as error:
                    errors.append(str(error))
                    login = None
                if login is not None:
                    stored_client_id = values["email"]
                    stored_tenant_id = login.get("tenant_id") or "organizations"
                    stored_secret = login["refresh_token"]
                    credential = function.create_user_credential_object(
                        stored_tenant_id, stored_secret, proxies=proxies
                    )
            elif values["auth_type"] == "user":
                # 沿用已有 refresh token（如只换代理/补查地区）
                credential = azure_credential(credential_record)
                if values["email"]:
                    stored_client_id = values["email"]
            else:
                secret = stored_secret
                if secret is None:
                    secret = credential_record.get_client_secret()
                credential = function.create_credential_object(
                    stored_tenant_id, stored_client_id, secret, proxies=proxies,
                )
            if not errors and credential is not None:
                if not values["subscription_id"]:
                    # 切换授权方式时订阅可能变化，重新自动查询；
                    # 同方式编辑沿用原订阅
                    if values["auth_type"] != existing_auth:
                        resolve_missing_subscription(values, credential, proxies)
                    else:
                        values["subscription_id"] = credential_record.subscription_id
                function.validate_credential(
                    values["subscription_id"], credential, proxies=proxies,
                )
                allowed_locations, location_note = query_allowed_locations(
                    values["subscription_id"], credential, proxies,
                )
                subscription_state, state_note = query_subscription_state(
                    values["subscription_id"], credential, proxies,
                )
        except function.SubscriptionLookupError as error:
            errors.append(str(error))
        except Exception as error:
            errors.append(friendly_error_message(error, context="验证 Azure 管理账户失败"))
    if errors:
        values.pop("azure_password", None)
        modal_state = account_modal_state(
            "edit", page, page_size, credential_record, values=values, errors=errors
        )
        return render_account_index(page, modal_state, page_size=page_size)
    subscription_changed = values["subscription_id"] != credential_record.subscription_id
    credential_record.account = values["account"]
    credential_record.email = values["email"] or None
    credential_record.auth_type = values["auth_type"]
    credential_record.client_id = stored_client_id
    credential_record.tenant_id = stored_tenant_id
    credential_record.subscription_id = values["subscription_id"]
    credential_record.proxy_id = values["proxy_id"]
    if credentials_changed:
        credential_record.set_allowed_locations(allowed_locations)
    if subscription_changed:
        credential_record.cost_api_status = None
        if not subscription_state:
            # 换了订阅又没查到新状态，旧状态作废
            credential_record.subscription_state = None
            credential_record.subscription_state_checked_at = None
    if subscription_state:
        credential_record.subscription_state = subscription_state
        credential_record.subscription_state_checked_at = datetime.utcnow()
    if stored_secret is not None:
        credential_record.set_client_secret(stored_secret)
    db.session.commit()
    clear_cost_cache(credential_record.id)
    clear_vm_cache(credential_record.id)
    if credentials_changed:
        flash("管理账户已更新并通过 Azure 身份验证。{}{}".format(
            location_note, " " + state_note if state_note else ""))
    else:
        flash("管理账户已更新。")
    return redirect(url_for("index", page=page, per_page=page_size))


@app.route("/account/<int:credential_id>/rename", methods=["POST"])
@login_required
def account_rename(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    page = page_number(request.form.get("page"))
    page_size = parse_page_size(request.form.get("per_page"), ACCOUNT_PAGE_SIZE)
    account = request.form.get("account", "").strip()
    if not account:
        flash("账号名称不能为空")
    elif len(account) > 120:
        flash("账号名称不能超过 120 个字符")
    else:
        credential_record.account = account
        db.session.commit()
        clear_cost_cache(credential_record.id)
        clear_vm_cache(credential_record.id)
        flash("账号名称已修改。")
    return redirect(url_for("index", page=page, per_page=page_size))




@app.route("/account/<int:credential_id>/proxy", methods=["POST"])
@login_required
def account_proxy(credential_id):
    """账号列表里直接更换 API 出站代理，不重新验证 Azure。"""
    credential_record = Credential.query.get_or_404(credential_id)
    page = page_number(request.form.get("page"))
    page_size = parse_page_size(request.form.get("per_page"), ACCOUNT_PAGE_SIZE)
    proxy_id = request.form.get("proxy_id", "").strip()
    if proxy_id and (not proxy_id.isdigit() or Proxy.query.get(int(proxy_id)) is None):
        flash("所选代理不存在，请刷新后重新选择")
    else:
        credential_record.proxy_id = int(proxy_id) if proxy_id else None
        db.session.commit()
        clear_cost_cache(credential_record.id)
        clear_vm_cache(credential_record.id)
        flash("代理已更换为{}，之后的登录和 API 调用都走这个代理。".format(
            credential_record.proxy.name if credential_record.proxy else "直连"))
    return redirect(url_for("index", page=page, per_page=page_size))


@app.route("/account/<int:credential_id>/subscription-status", methods=["POST"])
@login_required
def account_subscription_status(credential_id):
    """重新查询该账号订阅状态并保存；失败保留旧状态。"""
    credential_record = Credential.query.get_or_404(credential_id)
    page = page_number(request.form.get("page"))
    page_size = parse_page_size(request.form.get("per_page"), ACCOUNT_PAGE_SIZE)
    try:
        status = function.fetch_subscription_status(
            credential_record.subscription_id,
            azure_credential(credential_record),
            proxies=account_proxies(credential_record),
        )
        state = (status or {}).get("state") or ""
        if not state:
            raise RuntimeError("查询订阅状态失败：微软未返回订阅状态")
        credential_record.subscription_state = state
        credential_record.subscription_state_checked_at = datetime.utcnow()
        db.session.commit()
        flash("账号 {} 订阅状态：{}".format(
            credential_record.account,
            SUBSCRIPTION_STATE_LABELS.get(state, state)))
    except Exception as error:
        db.session.rollback()
        flash(friendly_error_message(error, context="查询订阅状态失败"))
    return redirect(url_for("index", page=page, per_page=page_size))


@app.route("/account/<int:credential_id>/delete", methods=["POST"])
@login_required
def account_delete(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    db.session.delete(credential_record)
    db.session.commit()
    clear_cost_cache(credential_id)
    clear_vm_cache(credential_id)
    flash("本地管理账户已删除，Azure 资源不受影响")
    return redirect(url_for(
        "index",
        page=page_number(request.form.get("page")),
        per_page=parse_page_size(request.form.get("per_page"), ACCOUNT_PAGE_SIZE),
    ))


@app.route("/account/<int:credential_id>/vm/create", methods=["GET", "POST"])
@login_required
def create_vm(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    if request.method == "POST":
        values, errors = vm_form_data(request.form, credential_record)
        if errors:
            return create_vm_template(credential_record, values, errors), 400
        for name in values["names"]:
            username, password = generate_vm_credentials()
            queue_operation(
                credential_record,
                "创建 VM",
                name,
                create_vm_operation,
                (
                    name,
                    values["location"],
                    username,
                    password,
                    values["size"],
                    values["os"],
                    values["custom"],
                    values["disk"],
                    values["ipv6"],
                ),
            )
        flash("已提交 {} 个 VM 创建任务".format(len(values["names"])))
        return redirect(url_for("operation_logs", credential_id=credential_id))
    return create_vm_template(credential_record)


@app.route("/account/<int:credential_id>/vms")
@login_required
def vm_list(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    operation_status_url = None
    operation_id = request.args.get("operation_id", "").strip()
    if operation_id.isdigit():
        operation_log = OperationLog.query.filter(
            OperationLog.id == int(operation_id),
            OperationLog.credential_id == credential_id,
            OperationLog.action.in_(["更换 IP", "更换 IPv6"]),
        ).first()
        if operation_log is not None:
            operation_status_url = url_for(
                "vm_operation_status",
                credential_id=credential_id,
                operation_id=operation_log.id,
            )
    return render_template(
        "list.html",
        credential=credential_record,
        operation_status_url=operation_status_url,
    )


@app.route("/account/<int:credential_id>/vms/data")
@login_required
def vm_list_data(credential_id):
    credential_record = Credential.query.get(credential_id)
    if credential_record is None:
        return jsonify(error="账号不存在或已删除"), 404
    try:
        vms = get_cached_vm_list(
            credential_record,
            user_vm_cache_days(),
            force_refresh=request.args.get("refresh") == "1",
        )
    except Exception as error:
        return jsonify(error=friendly_error_message(
            error,
            context="读取账号 {} 的 VM 列表失败".format(credential_record.id),
        )), 502
    return jsonify(
        html=render_template("_vm_rows.html", vms=vms, credential=credential_record),
        count=len(vms),
    )


@app.route("/account/<int:credential_id>/vm/change-ip/<int:operation_id>/status")
@login_required
def vm_operation_status(credential_id, operation_id):
    operation_log = OperationLog.query.filter(
        OperationLog.id == operation_id,
        OperationLog.credential_id == credential_id,
        OperationLog.action.in_(["更换 IP", "更换 IPv6"]),
    ).first_or_404()
    return jsonify(
        status=operation_log.status,
        finished=operation_log.status not in ACTIVE_TASK_STATUSES,
        target=operation_log.target,
    )


@app.route("/costs")
@login_required
def cost_overview():
    credentials = Credential.query.order_by(Credential.id.asc()).all()
    selected_credential = None
    credential_id = request.args.get("credential_id", "").strip()
    if credential_id.isdigit():
        selected_credential = Credential.query.get_or_404(int(credential_id))
    elif credentials:
        selected_credential = credentials[0]
    return render_template(
        "costs.html",
        credentials=credentials,
        selected_credential=selected_credential,
    )


@app.route("/account/<int:credential_id>/costs/data")
@login_required
def cost_overview_data(credential_id):
    credential_record = Credential.query.get(credential_id)
    if credential_record is None:
        return jsonify(error="账号不存在或已删除"), 404
    force_refresh = request.args.get("refresh") == "1"
    if credential_record.cost_api_status == COST_API_UNSUPPORTED and not force_refresh:
        return jsonify(html=render_template("_cost_unavailable.html"))
    try:
        overview = get_cached_cost_overview(
            credential_record,
            force_refresh=force_refresh,
        )
    except cost_management.CostManagementUnsupportedError as error:
        app.logger.info(
            "账号 %s 的订阅报价不支持 Cost Management API，code=%s",
            credential_record.id,
            error.error_code,
        )
        if credential_record.cost_api_status != COST_API_UNSUPPORTED:
            credential_record.cost_api_status = COST_API_UNSUPPORTED
            db.session.commit()
        return jsonify(html=render_template("_cost_unavailable.html"))
    except cost_management.CostManagementError as error:
        app.logger.warning(
            "读取账号 %s 的费用失败，HTTP=%s，code=%s",
            credential_record.id,
            error.status_code,
            error.error_code,
        )
        response_status = 429 if error.status_code == 429 else 502
        return jsonify(error=str(error), retry_after=error.retry_after), response_status
    except Exception as error:
        return jsonify(error=friendly_error_message(
            error,
            context="读取账号 {} 的费用失败".format(credential_record.id),
        )), 502
    if credential_record.cost_api_status != COST_API_SUPPORTED:
        credential_record.cost_api_status = COST_API_SUPPORTED
    if db.session.is_modified(credential_record):
        db.session.commit()
    return jsonify(
        html=render_template(
            "_cost_overview.html",
            overview=overview,
            credential=credential_record,
        )
    )


@app.route("/account/<int:credential_id>/vm/start", methods=["POST"])
@login_required
def start_vm(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    resource_group, vm_name = validate_vm_target(request.form)
    queue_operation(
        credential_record, "启动 VM", "{}/{}".format(resource_group, vm_name), function.start_vm,
        (resource_group, vm_name),
    )
    flash("启动任务已提交")
    return redirect(url_for("vm_list", credential_id=credential_id))


@app.route("/account/<int:credential_id>/vm/stop", methods=["POST"])
@login_required
def stop_vm(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    resource_group, vm_name = validate_vm_target(request.form)
    queue_operation(
        credential_record, "停止 VM", "{}/{}".format(resource_group, vm_name), function.stop_vm,
        (resource_group, vm_name),
    )
    flash("停止任务已提交")
    return redirect(url_for("vm_list", credential_id=credential_id))


@app.route("/account/<int:credential_id>/vm/change-ip", methods=["POST"])
@login_required
def changeip_vm(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    resource_group, vm_name = validate_vm_target(request.form)
    operation_id = queue_operation(
        credential_record, "更换 IP", "{}/{}".format(resource_group, vm_name), function.change_ip,
        (resource_group, vm_name),
    )
    flash("更换 IP 任务已提交")
    return redirect(url_for(
        "vm_list",
        credential_id=credential_id,
        operation_id=operation_id,
    ))


@app.route("/account/<int:credential_id>/vm/change-ipv6", methods=["POST"])
@login_required
def changeipv6_vm(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    resource_group, vm_name = validate_vm_target(request.form)
    operation_id = queue_operation(
        credential_record, "更换 IPv6", "{}/{}".format(resource_group, vm_name),
        function.change_ip, (resource_group, vm_name, "IPV6"),
    )
    flash("更换 IPv6 任务已提交")
    return redirect(url_for(
        "vm_list",
        credential_id=credential_id,
        operation_id=operation_id,
    ))


@app.route("/account/<int:credential_id>/vm/delete-ipv6", methods=["POST"])
@login_required
def deleteipv6_vm(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    resource_group, vm_name = validate_vm_target(request.form)
    clear_vm_cache(credential_record.id)
    queue_operation(
        credential_record, "删除 IPv6", "{}/{}".format(resource_group, vm_name),
        function.delete_public_ip, (resource_group, vm_name, "IPV6"),
    )
    flash("删除 IPv6 任务已提交")
    return redirect(url_for("vm_list", credential_id=credential_id))


@app.route("/account/<int:credential_id>/vm/delete-ipv4", methods=["POST"])
@login_required
def deleteipv4_vm(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    resource_group, vm_name = validate_vm_target(request.form)
    clear_vm_cache(credential_record.id)
    queue_operation(
        credential_record, "删除 IPv4", "{}/{}".format(resource_group, vm_name),
        function.delete_public_ip, (resource_group, vm_name, "IPV4"),
    )
    flash("删除 IPv4 任务已提交")
    return redirect(url_for("vm_list", credential_id=credential_id))


@app.route("/account/<int:credential_id>/vm/delete", methods=["POST"])
@login_required
def delete_vm(credential_id):
    credential_record = Credential.query.get_or_404(credential_id)
    resource_group, vm_name = validate_vm_target(request.form)
    queue_operation(
        credential_record, "删除 VM", vm_name, function.delete_vm,
        (resource_group,),
    )
    flash("VM 删除任务已提交")
    return redirect(url_for("index"))




@app.route("/account/<int:credential_id>/quota")
@login_required
def account_quota(credential_id):
    record = Credential.query.get_or_404(credential_id)
    locations = record.get_allowed_locations() or ["southeastasia"]
    rows = function.quota_usage(record.subscription_id, azure_credential(record), locations, proxies=account_proxies(record))
    for row in rows:
        row["location"] = LOCATION_LABELS.get(row["location"], row["location"])
    asia = ["新加坡", "马来西亚西部", "中国香港", "日本东京", "日本西部", "韩国中部", "韩国南部", "印度中部", "印度南部", "印度西部"]
    rows.sort(key=lambda r: (asia.index(r["location"]) if r["location"] in asia else 99, r["location"],
                             ["B2ats_v2 免费", "B2pts_v2 免费", "B1s 免费"].index(r["name"]) if r["name"] in ["B2ats_v2 免费", "B2pts_v2 免费", "B1s 免费"] else 9))
    return render_template("quota.html", record=record, rows=rows)

@app.route("/logs/clear", methods=["POST"])
@login_required
def operation_logs_clear():
    OperationLog.query.delete()
    db.session.commit()
    flash("任务日志已清空。")
    return redirect(url_for("operation_logs"))

@app.route("/logs")
@login_required
def operation_logs():
    status = request.args.get("status", "").strip()
    credential_id = request.args.get("credential_id", "").strip()
    keyword = request.args.get("q", "").strip()
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    selected_page_size = parse_page_size(request.args.get("per_page"), ACCOUNT_PAGE_SIZE)

    query = OperationLog.query
    if status in TASK_STATUSES:
        query = query.filter(OperationLog.status == status)
    if credential_id.isdigit():
        query = query.filter(OperationLog.credential_id == int(credential_id))
    if keyword:
        pattern = "%{}%".format(keyword)
        query = query.filter(or_(
            OperationLog.account.ilike(pattern),
            OperationLog.action.ilike(pattern),
            OperationLog.target.ilike(pattern),
        ))
    pagination = query.order_by(OperationLog.created_at.desc()).paginate(
        page=page,
        per_page=selected_page_size,
        error_out=False,
    )
    if pagination.pages and page > pagination.pages:
        pagination = query.order_by(OperationLog.created_at.desc()).paginate(
            page=pagination.pages,
            per_page=selected_page_size,
            error_out=False,
        )
    has_active_tasks = OperationLog.query.filter(OperationLog.status.in_(ACTIVE_TASK_STATUSES)).first() is not None
    return render_template(
        "logs.html",
        pagination=pagination,
        credentials=Credential.query.order_by(Credential.account).all(),
        statuses=TASK_STATUSES,
        selected_status=status,
        selected_credential_id=credential_id,
        keyword=keyword,
        has_active_tasks=has_active_tasks,
        page_size_options=PAGE_SIZE_OPTIONS,
        selected_page_size=selected_page_size,
    )


if __name__ == "__main__":
    app.run(port=18888, host="127.0.0.1")
