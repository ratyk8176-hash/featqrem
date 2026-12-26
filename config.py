from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

APP_NAME = "featqrem"
APP_VERSION = "2.1.1"

TOKEN_RE = re.compile(r"^\d{5,15}:[A-Za-z0-9_-]{30,60}$")
TOKEN_FIND_RE = re.compile(r"(?<!\d)\d{5,15}:[A-Za-z0-9_-]{25,}")

DEFAULT_APPS: dict[str, str] = {
    "Браузер": "https://google.com",
    "Проводник": "explorer.exe",
    "Блокнот": "notepad.exe",
    "Калькулятор": "calc.exe",
    "Диспетчер задач": "taskmgr.exe",
    "Настройки Windows": "ms-settings:",
}


def get_app_dir() -> Path:
    """Return directory containing the script or frozen executable."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def get_config_path() -> Path:
    return get_app_dir() / "config.json"


def normalize_token(raw: str) -> str:
    """Clean pasted bot token from whitespace, quotes, or accidental 'bot' prefix."""
    token = raw.strip().strip('"').strip("'").strip()
    if token.lower().startswith("bot") and TOKEN_RE.match(token[3:]):
        token = token[3:]
    return token


def is_valid_token_format(token: str) -> bool:
    return bool(TOKEN_RE.match(token.strip()))


def parse_admin_id(raw: str) -> int | None:
    """Parse pasted Telegram numeric User ID."""
    cleaned = raw.strip().strip('"').strip("'").replace(" ", "").replace("_", "")
    if not cleaned.isdigit():
        return None
    val = int(cleaned)
    return val if val > 0 else None


def redact_secrets(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Mask Telegram bot tokens and explicit secrets before logging or displaying."""
    out = str(text)
    for secret in extra_secrets:
        if secret and len(secret) >= 8:
            out = out.replace(secret, "***REDACTED***")
    return TOKEN_FIND_RE.sub("***BOT_TOKEN***", out)


def is_private_or_local_host(host: str) -> bool:
    """Return True if host is localhost, internal name, or non-public IP literal."""
    h = host.strip().lower().rstrip(".")
    if not h or h == "localhost" or h.endswith((".local", ".internal", ".localhost")):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return not ip.is_global
    except ValueError:
        return False


def restrict_file_permissions(path: Path) -> None:
    """Restrict file or directory ACL on Windows to the current user only (best-effort)."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
        except OSError:
            pass
        return
    user = os.environ.get("USERNAME", "").strip()
    if not user:
        return
    domain = os.environ.get("USERDOMAIN", "").strip()
    principal = f"{domain}\\{user}" if domain else user
    perm = f"{principal}:(OI)(CI)(F)" if path.is_dir() else f"{principal}:(R,W)"
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", perm],
            capture_output=True,
            check=False,
            timeout=5,
            startupinfo=startupinfo,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:
        pass


def normalize_http_url(raw: str) -> str | None:
    """Validate and normalize an http(s) URL (rejects control chars & non-http schemes)."""
    if not raw or any(ord(ch) < 32 for ch in raw):
        return None
    url = raw.strip()
    if not url or any(ch.isspace() for ch in url):
        return None
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if parsed.username or parsed.password:
        return None
    host = parsed.hostname
    if not host:
        return None
    if host.lower() != "localhost" and "." not in host:
        return None
    try:
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return None
    except ValueError:
        return None
    return url


def normalize_proxy_url(raw: str) -> str:
    """Validate optional HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:7890)."""
    val = raw.strip().strip('"').strip("'").strip()
    if not val:
        return ""
    if "://" not in val:
        val = "http://" + val
    parsed = urlparse(val)
    if parsed.scheme.lower() not in ("http", "https"):
        return ""
    if not parsed.hostname:
        return ""
    try:
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            return ""
    except ValueError:
        return ""
    return val


@dataclass
class AlertSettings:
    startup_notify: bool = True
    cpu_alert_enabled: bool = False
    cpu_threshold: int = 92
    ram_alert_enabled: bool = False
    ram_threshold: int = 92
    battery_alert_enabled: bool = True
    battery_threshold: int = 20


@dataclass
class ExperimentalSettings:
    auto_detect_proxy: bool = True
    fast_jpeg_screenshots: bool = False
    lite_screenshot_resize: bool = False
    extra_power_buttons: bool = False
    detailed_cpu_cores: bool = False
    confirm_window_actions: bool = True
    auto_reconnect: bool = True


@dataclass
class AppConfig:
    bot_token: str = ""
    admin_id: int = 0
    bot_username: str = ""
    bot_first_name: str = ""
    proxy_url: str = ""
    apps: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_APPS))
    alerts: AlertSettings = field(default_factory=AlertSettings)
    experimental: ExperimentalSettings = field(default_factory=ExperimentalSettings)
    tts_rate: int = 175
    tts_volume: float = 1.0
    screenshot_delay_sec: int = 5
    volume_step: int = 10

    def is_configured(self) -> bool:
        return is_valid_token_format(self.bot_token) and self.admin_id > 0

    def masked_token(self) -> str:
        t = self.bot_token
        if len(t) <= 14:
            return "***"
        return f"{t[:8]}...{t[-6:]}"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AppConfig":
        alerts_raw = data.get("alerts")
        alerts = AlertSettings()
        if isinstance(alerts_raw, dict):
            alerts = AlertSettings(
                startup_notify=bool(alerts_raw.get("startup_notify", True)),
                cpu_alert_enabled=bool(alerts_raw.get("cpu_alert_enabled", False)),
                cpu_threshold=max(50, min(99, int(alerts_raw.get("cpu_threshold", 92)))),
                ram_alert_enabled=bool(alerts_raw.get("ram_alert_enabled", False)),
                ram_threshold=max(50, min(99, int(alerts_raw.get("ram_threshold", 92)))),
                battery_alert_enabled=bool(alerts_raw.get("battery_alert_enabled", True)),
                battery_threshold=max(5, min(50, int(alerts_raw.get("battery_threshold", 20)))),
            )

        apps_raw = data.get("apps")
        if isinstance(apps_raw, dict) and apps_raw:
            apps = {str(k).strip(): str(v).strip() for k, v in apps_raw.items() if str(k).strip() and str(v).strip()}
        else:
            apps = dict(DEFAULT_APPS)

        admin_raw = data.get("admin_id", 0)
        try:
            admin_id = int(admin_raw)
        except (TypeError, ValueError):
            admin_id = 0

        tts_rate = data.get("tts_rate", 175)
        try:
            tts_rate = max(80, min(300, int(tts_rate)))
        except (TypeError, ValueError):
            tts_rate = 175

        tts_volume = data.get("tts_volume", 1.0)
        try:
            tts_volume = max(0.1, min(1.0, float(tts_volume)))
        except (TypeError, ValueError):
            tts_volume = 1.0

        volume_step = data.get("volume_step", 10)
        try:
            volume_step = max(2, min(25, int(volume_step)))
        except (TypeError, ValueError):
            volume_step = 10

        exp_raw = data.get("experimental")
        experimental = ExperimentalSettings()
        if isinstance(exp_raw, dict):
            experimental = ExperimentalSettings(
                auto_detect_proxy=bool(exp_raw.get("auto_detect_proxy", True)),
                fast_jpeg_screenshots=bool(exp_raw.get("fast_jpeg_screenshots", False)),
                lite_screenshot_resize=bool(exp_raw.get("lite_screenshot_resize", False)),
                extra_power_buttons=bool(exp_raw.get("extra_power_buttons", False)),
                detailed_cpu_cores=bool(exp_raw.get("detailed_cpu_cores", False)),
                confirm_window_actions=bool(exp_raw.get("confirm_window_actions", True)),
                auto_reconnect=bool(exp_raw.get("auto_reconnect", True)),
            )

        return cls(
            bot_token=normalize_token(str(data.get("bot_token", ""))),
            admin_id=admin_id if admin_id > 0 else 0,
            bot_username=str(data.get("bot_username", "")).strip(),
            bot_first_name=str(data.get("bot_first_name", "")).strip(),
            proxy_url=normalize_proxy_url(str(data.get("proxy_url", ""))),
            apps=apps,
            alerts=alerts,
            experimental=experimental,
            tts_rate=tts_rate,
            tts_volume=tts_volume,
            screenshot_delay_sec=max(1, min(30, int(data.get("screenshot_delay_sec", 5)))),
            volume_step=volume_step,
        )


def load_config(path: Path | None = None) -> AppConfig | None:
    cfg_path = path or get_config_path()
    if not cfg_path.exists():
        return None
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        return AppConfig.from_dict(raw)
    except Exception:
        return None


def save_config(cfg: AppConfig, path: Path | None = None) -> Path:
    """Save config atomically so crashes never corrupt config.json."""
    cfg_path = path or get_config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(cfg.to_dict(), ensure_ascii=False, indent=2)
    fd, tmp_name = tempfile.mkstemp(dir=str(cfg_path.parent), prefix=".cfg_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            tmp_file.write(payload)
        # Lock ACL before moving into place so config.json is never broadly readable
        restrict_file_permissions(tmp_path)
        os.replace(tmp_name, cfg_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return cfg_path
