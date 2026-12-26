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
APP_VERSION = "2.2.1"

TOKEN_RE = re.compile(r"^\d{4,20}:[A-Za-z0-9_-]{25,120}$")
TOKEN_FIND_RE = re.compile(r"(?<!\d)\d{4,20}:[A-Za-z0-9_-]{25,}")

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


def get_user_config_dir() -> Path:
    """Return persistent per-user config directory (%APPDATA%\\featqrem on Windows)."""
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata:
            return Path(appdata) / APP_NAME
    return Path.home() / ".config" / APP_NAME


def _is_temp_dir(path: Path) -> bool:
    """Detect if app is running straight out of a temporary archive-extraction folder."""
    try:
        resolved = str(path.resolve()).lower()
        temp_roots = [
            tempfile.gettempdir(),
            os.environ.get("TEMP", ""),
            os.environ.get("TMP", ""),
        ]
        for root in temp_roots:
            if not root:
                continue
            root_norm = str(Path(root).resolve()).lower()
            if resolved == root_norm or resolved.startswith(root_norm + os.sep):
                return True
    except Exception:
        pass
    return False


def _dir_is_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        fd, probe = tempfile.mkstemp(dir=str(path), prefix=".perm_", suffix=".tmp")
        os.close(fd)
        os.unlink(probe)
        return True
    except OSError:
        return False


def get_portable_config_path() -> Path:
    return get_app_dir() / "config.json"


def get_user_config_path() -> Path:
    return get_user_config_dir() / "config.json"


def get_config_path() -> Path:
    """Return active config path: existing portable -> existing %APPDATA% -> writable non-temp dir."""
    portable = get_portable_config_path()
    user_cfg = get_user_config_path()
    if portable.exists():
        return portable
    if user_cfg.exists():
        return user_cfg
    app_dir = get_app_dir()
    if not _is_temp_dir(app_dir) and _dir_is_writable(app_dir):
        return portable
    return user_cfg


def get_all_config_paths() -> list[Path]:
    portable = get_portable_config_path()
    user_cfg = get_user_config_path()
    if portable.resolve() == user_cfg.resolve():
        return [portable]
    return [portable, user_cfg]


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


def _get_current_user_sid() -> str | None:
    """Get exact Windows SID (works on local, domain, and Microsoft accounts in any locale)."""
    if os.name != "nt":
        return None
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        res = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
            startupinfo=startupinfo,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if res.returncode == 0 and res.stdout.strip():
            parts = [p.strip().strip('"') for p in res.stdout.strip().splitlines()[0].split(",")]
            if len(parts) >= 2 and parts[1].startswith("S-1-"):
                return parts[1]
    except Exception:
        pass
    return None


def restrict_file_permissions(path: Path) -> None:
    """Restrict file or directory ACL on Windows to current user SID + SYSTEM + Admins (best-effort)."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
        except OSError:
            pass
        return
    sid = _get_current_user_sid()
    if not sid:
        # Never risk locking the user out with a guessed principal name
        return
    suffix = ":(OI)(CI)(F)" if path.is_dir() else ":(F)"
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        subprocess.run(
            [
                "icacls",
                str(path),
                "/inheritance:r",
                "/grant:r",
                f"*{sid}{suffix}",
                f"*S-1-5-18{suffix}",       # SYSTEM
                f"*S-1-5-32-544{suffix}",   # Administrators
            ],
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


def _safe_int(value: Any, default: int, lo: int, hi: int) -> int:
    try:
        if value is None or isinstance(value, bool):
            return default
        return max(lo, min(hi, int(value)))
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float, lo: float, hi: float) -> float:
    try:
        if value is None or isinstance(value, bool):
            return default
        return max(lo, min(hi, float(value)))
    except (TypeError, ValueError):
        return default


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
                cpu_threshold=_safe_int(alerts_raw.get("cpu_threshold"), 92, 50, 99),
                ram_alert_enabled=bool(alerts_raw.get("ram_alert_enabled", False)),
                ram_threshold=_safe_int(alerts_raw.get("ram_threshold"), 92, 50, 99),
                battery_alert_enabled=bool(alerts_raw.get("battery_alert_enabled", True)),
                battery_threshold=_safe_int(alerts_raw.get("battery_threshold"), 20, 5, 50),
            )

        apps_raw = data.get("apps")
        if isinstance(apps_raw, dict) and apps_raw:
            apps = {str(k).strip(): str(v).strip() for k, v in apps_raw.items() if str(k).strip() and str(v).strip()}
        else:
            apps = dict(DEFAULT_APPS)

        admin_id = _safe_int(data.get("admin_id"), 0, 0, 10**18)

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
            bot_token=normalize_token(str(data.get("bot_token") or "")),
            admin_id=admin_id if admin_id > 0 else 0,
            bot_username=str(data.get("bot_username") or "").strip(),
            bot_first_name=str(data.get("bot_first_name") or "").strip(),
            proxy_url=normalize_proxy_url(str(data.get("proxy_url") or "")),
            apps=apps,
            alerts=alerts,
            experimental=experimental,
            tts_rate=_safe_int(data.get("tts_rate"), 175, 80, 300),
            tts_volume=_safe_float(data.get("tts_volume"), 1.0, 0.1, 1.0),
            screenshot_delay_sec=_safe_int(data.get("screenshot_delay_sec"), 5, 1, 30),
            volume_step=_safe_int(data.get("volume_step"), 10, 2, 25),
        )


def _read_config_file(cfg_path: Path) -> AppConfig | None:
    if not cfg_path.exists():
        return None
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
        if not isinstance(raw, dict):
            return None
        return AppConfig.from_dict(raw)
    except Exception:
        return None


def load_config(path: Path | None = None) -> AppConfig | None:
    """Load config from explicit path, or check portable dir then persistent %APPDATA%\\featqrem."""
    if path is not None:
        return _read_config_file(path)
    for candidate in get_all_config_paths():
        cfg = _read_config_file(candidate)
        if cfg is not None:
            return cfg
    return None


def _atomic_write_config(cfg: AppConfig, cfg_path: Path) -> Path:
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(cfg.to_dict(), ensure_ascii=False, indent=2)
    fd, tmp_name = tempfile.mkstemp(dir=str(cfg_path.parent), prefix=".cfg_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            tmp_file.write(payload)
        restrict_file_permissions(tmp_path)
        os.replace(tmp_name, cfg_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return cfg_path


def save_config(cfg: AppConfig, path: Path | None = None) -> Path:
    """Save config atomically; falls back to %APPDATA%\\featqrem if exe dir is temp or read-only."""
    if path is not None:
        return _atomic_write_config(cfg, path)

    primary = get_config_path()
    try:
        saved = _atomic_write_config(cfg, primary)
        return saved
    except OSError:
        fallback = get_user_config_path()
        if fallback != primary:
            return _atomic_write_config(cfg, fallback)
        raise
