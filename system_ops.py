from __future__ import annotations

import asyncio
import ctypes
import html
import io
import ipaddress
import logging
from logging.handlers import RotatingFileHandler
import os
import platform
import queue
import socket
import subprocess
import threading
import time
import winsound
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.resolver import DefaultResolver
import mss
import psutil
from PIL import Image, ImageGrab

from config import is_private_or_local_host, normalize_http_url, redact_secrets, restrict_file_permissions

# Windows Virtual-Key Codes
VK_LWIN = 0x5B
VK_MENU = 0x12  # Alt
VK_F4 = 0x73
VK_D = 0x44
VK_VOLUME_MUTE = 0xAD
VK_VOLUME_DOWN = 0xAE
VK_VOLUME_UP = 0xAF
VK_MEDIA_NEXT_TRACK = 0xB0
VK_MEDIA_PREV_TRACK = 0xB1
VK_MEDIA_STOP = 0xB2
VK_MEDIA_PLAY_PAUSE = 0xB3
KEYEVENTF_KEYUP = 0x0002

# MessageBox flags
MB_OK = 0x00000000
MB_YESNO = 0x00000004
MB_ICONINFORMATION = 0x00000040
MB_ICONQUESTION = 0x00000020
MB_SYSTEMMODAL = 0x00001000
MB_TOPMOST = 0x00040000
MB_SETFOREGROUND = 0x00010000
IDYES = 6

MAX_TG_PHOTO_BYTES = 9 * 1024 * 1024  # Safe limit below Telegram 10MB photo cap

PROTECTED_PROCESSES = {
    "system",
    "system idle process",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "explorer.exe",
    "sihost.exe",
    "taskhostw.exe",
}

IS_WINDOWS = os.name == "nt"


# ---------------------------------------------------------------------------
# Thread-safe Event Logger (shared by Bot & Live CMD Dashboard)
# ---------------------------------------------------------------------------
@dataclass
class LogEntry:
    timestamp: str
    level: str   # INFO, OK, WARN, ERR, AUTH
    source: str  # BOT, SYS, CLI, NET
    message: str


class EventLog:
    def __init__(self, maxlen: int = 200, log_path: Path | None = None) -> None:
        self._items: deque[LogEntry] = deque(maxlen=maxlen)
        self._lock = threading.Lock()
        self.commands_handled = 0
        self.unauthorized_blocked = 0
        self._file_logger: logging.Logger | None = None
        if log_path is not None:
            try:
                log_path.parent.mkdir(parents=True, exist_ok=True)
                restrict_file_permissions(log_path.parent)
                logger = logging.getLogger(f"featqrem.file.{id(self)}")
                logger.setLevel(logging.INFO)
                logger.propagate = False
                handler = RotatingFileHandler(
                    str(log_path),
                    maxBytes=512 * 1024,
                    backupCount=2,
                    encoding="utf-8",
                )
                handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
                logger.addHandler(handler)
                restrict_file_permissions(log_path)
                self._file_logger = logger
            except Exception:
                self._file_logger = None

    def add(self, level: str, source: str, message: str) -> None:
        clean_msg = redact_secrets(message)
        entry = LogEntry(
            timestamp=datetime.now().strftime("%H:%M:%S"),
            level=level,
            source=source,
            message=clean_msg,
        )
        with self._lock:
            self._items.append(entry)
        if self._file_logger is not None:
            try:
                self._file_logger.info("[%s] %s: %s", level, source, clean_msg)
            except Exception:
                pass

    def close(self) -> None:
        if self._file_logger is not None:
            for h in list(self._file_logger.handlers):
                try:
                    h.close()
                    self._file_logger.removeHandler(h)
                except Exception:
                    pass
            self._file_logger = None

    def inc_command(self) -> None:
        with self._lock:
            self.commands_handled += 1

    def inc_blocked(self) -> None:
        with self._lock:
            self.unauthorized_blocked += 1

    def recent(self, count: int = 15) -> list[LogEntry]:
        with self._lock:
            items = list(self._items)
        return items[-count:]

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


# ---------------------------------------------------------------------------
# Shutdown Timer Tracker
# ---------------------------------------------------------------------------
class ShutdownTimer:
    def __init__(self) -> None:
        self._target: datetime | None = None
        self._lock = threading.Lock()

    def schedule(self, minutes: int) -> datetime:
        if minutes < 1:
            raise ValueError("Количество минут должно быть не меньше 1.")
        seconds = minutes * 60
        res = subprocess.run(
            ["shutdown", "/s", "/t", str(seconds)],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            # Windows returns 1190 if a shutdown is already scheduled; abort and reschedule
            subprocess.run(["shutdown", "/a"], capture_output=True, check=False)
            res = subprocess.run(
                ["shutdown", "/s", "/t", str(seconds)],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "Не удалось задать таймер")
        target = datetime.now() + timedelta(seconds=seconds)
        with self._lock:
            self._target = target
        return target

    def cancel(self) -> bool:
        res = subprocess.run(["shutdown", "/a"], capture_output=True, text=True, check=False)
        with self._lock:
            had = self._target is not None
            self._target = None
        return res.returncode == 0 or had

    def status_text(self) -> str:
        with self._lock:
            target = self._target
        if not target:
            return "Активного таймера нет."
        remaining = target - datetime.now()
        if remaining.total_seconds() <= 0:
            with self._lock:
                self._target = None
            return "Активного таймера нет."
        mins = int(remaining.total_seconds() // 60)
        secs = int(remaining.total_seconds() % 60)
        return f"Активен таймер: выключение в <b>{target.strftime('%H:%M:%S')}</b> (осталось {mins} мин {secs} сек)"


# ---------------------------------------------------------------------------
# Telegram Token Verification (live check via official Bot API)
# ---------------------------------------------------------------------------
# Known official api.telegram.org IPv4 addresses (used only when system DNS returns an unreachable one)
TELEGRAM_FALLBACK_IPS: tuple[str, ...] = (
    "149.154.167.220",
    "149.154.167.99",
    "149.154.167.41",
    "149.154.166.110",
)


async def resolve_best_telegram_ip(timeout: float = 2.0) -> tuple[str | None, float | None]:
    """Probe system DNS IP(s) and official Telegram Bot API IPs in parallel; return fastest (ip, ms)."""
    candidates: list[str] = []
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, "api.telegram.org", 443, socket.AF_INET, socket.SOCK_STREAM)
        for info in infos:
            ip = info[4][0]
            if ip not in candidates:
                candidates.append(ip)
    except Exception:
        pass
    for ip in TELEGRAM_FALLBACK_IPS:
        if ip not in candidates:
            candidates.append(ip)

    probes = await asyncio.gather(*(_tcp_probe(ip, 443, timeout=timeout) for ip in candidates))
    working = [(ip, p["ms"]) for ip, p in zip(candidates, probes) if p["ok"] and p["ms"] is not None]
    if not working:
        return None, None
    working.sort(key=lambda item: item[1])
    return working[0]


class TelegramFallbackResolver(AbstractResolver):
    """Route api.telegram.org to the fastest reachable official IP while keeping full TLS verification."""

    def __init__(self, preferred_ip: str | None = None) -> None:
        self._preferred_ip = preferred_ip
        self._default = DefaultResolver()

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        if host.lower() == "api.telegram.org":
            if self._preferred_ip:
                return [
                    {
                        "hostname": host,
                        "host": self._preferred_ip,
                        "port": port,
                        "family": socket.AF_INET,
                        "proto": 0,
                        "flags": socket.AI_NUMERICHOST,
                    }
                ]
            best_ip, _ = await resolve_best_telegram_ip(timeout=2.0)
            if best_ip:
                self._preferred_ip = best_ip
                return [
                    {
                        "hostname": host,
                        "host": best_ip,
                        "port": port,
                        "family": socket.AF_INET,
                        "proto": 0,
                        "flags": socket.AI_NUMERICHOST,
                    }
                ]
        return await self._default.resolve(host, port, family)

    async def close(self) -> None:
        await self._default.close()


async def verify_telegram_token(
    token: str,
    timeout_sec: float = 6.0,
    proxy_url: str | None = None,
    preferred_ip: str | None = None,
) -> dict[str, Any]:
    url = f"https://api.telegram.org/bot{token}/getMe"
    timeout = aiohttp.ClientTimeout(total=timeout_sec)
    proxy = proxy_url.strip() if proxy_url and proxy_url.strip() else None
    connector = None
    if not proxy:
        if not preferred_ip:
            preferred_ip, _ = await resolve_best_telegram_ip(timeout=2.0)
        if preferred_ip:
            connector = aiohttp.TCPConnector(resolver=TelegramFallbackResolver(preferred_ip))
    try:
        async with aiohttp.ClientSession(timeout=timeout, connector=connector) as session:
            async with session.get(url, proxy=proxy) as resp:
                data = await resp.json(content_type=None)
                if resp.status == 200 and data.get("ok"):
                    result = data.get("result", {})
                    return {
                        "ok": True,
                        "username": result.get("username", ""),
                        "first_name": result.get("first_name", ""),
                        "bot_id": result.get("id", 0),
                        "network_error": False,
                        "error": "",
                    }
                desc = data.get("description", f"HTTP {resp.status}")
                return {
                    "ok": False,
                    "username": "",
                    "first_name": "",
                    "bot_id": 0,
                    "network_error": False,
                    "error": desc,
                }
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as exc:
        return {
            "ok": False,
            "username": "",
            "first_name": "",
            "bot_id": 0,
            "network_error": True,
            "error": str(exc) or exc.__class__.__name__,
        }


# ---------------------------------------------------------------------------
# Helpers & Formatting
# ---------------------------------------------------------------------------
def make_bar(percent: float, width: int = 10) -> str:
    pct = max(0.0, min(100.0, percent))
    filled = int(round((pct / 100.0) * width))
    return "█" * filled + "░" * (width - filled)


def format_bytes(num_bytes: float) -> str:
    units = ["Б", "КБ", "МБ", "ГБ", "ТБ"]
    val = float(num_bytes)
    for unit in units:
        if abs(val) < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "Б" else f"{int(val)} {unit}"
        val /= 1024.0
    return f"{val:.1f} ТБ"


def format_uptime(seconds: int) -> str:
    days, rem = divmod(max(0, seconds), 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f"{days} д {hours} ч {minutes} м"
    if hours > 0:
        return f"{hours} ч {minutes} м {secs} с"
    return f"{minutes} м {secs} с"


# ---------------------------------------------------------------------------
# Screenshot (multi-monitor with auto JPEG fallback)
# ---------------------------------------------------------------------------
def _mss_factory():
    return getattr(mss, "MSS", mss.mss)()


def list_monitors() -> list[dict[str, int]]:
    """Return list of monitors with 1-based index (0 = all screens)."""
    with _mss_factory() as sct:
        result = []
        for idx, mon in enumerate(sct.monitors):
            result.append(
                {
                    "index": idx,
                    "width": int(mon["width"]),
                    "height": int(mon["height"]),
                    "left": int(mon["left"]),
                    "top": int(mon["top"]),
                }
            )
        return result


def capture_screenshot(
    monitor_index: int = 0,
    fast_jpeg: bool = False,
    max_width: int | None = None,
) -> tuple[bytes, str, int, int]:
    """Capture screen and return (image_bytes, filename, width, height)."""
    img: Image.Image | None = None
    mss_err: Exception | None = None
    try:
        with _mss_factory() as sct:
            if monitor_index < 0 or monitor_index >= len(sct.monitors):
                monitor_index = 0
            mon = sct.monitors[monitor_index]
            raw = sct.grab(mon)
            img = Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")
    except Exception as exc:
        mss_err = exc

    if img is None:
        try:
            img = ImageGrab.grab(all_screens=(monitor_index == 0)).convert("RGB")
        except Exception as grab_err:
            raise RuntimeError(
                f"Экран недоступен (возможно, экран заблокирован или нет доступа к рабочему столу). "
                f"mss: {mss_err}; ImageGrab: {grab_err}"
            ) from grab_err

    if max_width and img.width > max_width:
        ratio = max_width / float(img.width)
        new_h = max(1, int(img.height * ratio))
        img = img.resize((max_width, new_h), Image.Resampling.LANCZOS)

    width, height = img.size
    buf = io.BytesIO()
    if fast_jpeg:
        img.save(buf, format="JPEG", quality=82, optimize=True)
        data = buf.getvalue()
        filename = f"screen_{monitor_index}.jpg"
    else:
        img.save(buf, format="PNG", optimize=False)
        data = buf.getvalue()
        filename = f"screen_{monitor_index}.png"

    if len(data) > MAX_TG_PHOTO_BYTES:
        qualities = (72, 58, 45) if fast_jpeg else (88, 75, 60)
        for quality in qualities:
            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=quality, optimize=True)
            data = buf.getvalue()
            filename = f"screen_{monitor_index}.jpg"
            if len(data) <= MAX_TG_PHOTO_BYTES:
                break
        if len(data) > MAX_TG_PHOTO_BYTES:
            img.thumbnail((2560, 1440), Image.Resampling.LANCZOS)
            buf = io.BytesIO()
            img.save(buf, format="JPEG", quality=80, optimize=True)
            data = buf.getvalue()
            width, height = img.size

    return data, filename, width, height


# ---------------------------------------------------------------------------
# System Status & GPU Info
# ---------------------------------------------------------------------------
def get_gpu_info() -> list[str]:
    """Query NVIDIA GPU stats via nvidia-smi if installed."""
    try:
        startupinfo = None
        creationflags = 0
        if IS_WINDOWS:
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            creationflags = subprocess.CREATE_NO_WINDOW
        res = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,temperature.gpu,utilization.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
            startupinfo=startupinfo,
            creationflags=creationflags,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return []
        lines = []
        for row in res.stdout.strip().splitlines():
            parts = [p.strip() for p in row.split(",")]
            if len(parts) >= 5:
                name, temp, util, mem_used, mem_total = parts[:5]
                lines.append(f"{name}: {util}% | {temp}°C | VRAM {mem_used}/{mem_total} МБ")
        return lines
    except Exception:
        return []


def collect_status_snapshot(include_per_core: bool = False) -> dict[str, Any]:
    cpu_total = psutil.cpu_percent(interval=0.4)
    cpu_per_core = psutil.cpu_percent(interval=0.1, percpu=True) if include_per_core else []
    cpu_freq = psutil.cpu_freq()
    mem = psutil.virtual_memory()
    uptime_sec = int(time.time() - psutil.boot_time())

    disks = []
    seen_mounts = set()
    for part in psutil.disk_partitions(all=False):
        if part.mountpoint in seen_mounts or "cdrom" in part.opts.lower():
            continue
        seen_mounts.add(part.mountpoint)
        try:
            usage = psutil.disk_usage(part.mountpoint)
            disks.append(
                {
                    "mount": part.mountpoint,
                    "free": usage.free,
                    "total": usage.total,
                    "percent": usage.percent,
                }
            )
        except OSError:
            continue

    battery = None
    try:
        bat = psutil.sensors_battery()
        if bat is not None:
            battery = {
                "percent": round(bat.percent),
                "plugged": bool(bat.power_plugged),
                "secsleft": bat.secsleft,
            }
    except Exception:
        battery = None

    top_procs = get_top_processes(limit=5)
    gpus = get_gpu_info()

    return {
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "uptime": format_uptime(uptime_sec),
        "cpu_total": cpu_total,
        "cpu_per_core": cpu_per_core,
        "cpu_cores_phys": psutil.cpu_count(logical=False) or 0,
        "cpu_cores_log": psutil.cpu_count(logical=True) or 0,
        "cpu_freq_mhz": round(cpu_freq.current) if cpu_freq else None,
        "ram_used": mem.used,
        "ram_total": mem.total,
        "ram_percent": mem.percent,
        "disks": disks,
        "battery": battery,
        "gpus": gpus,
        "top_procs": top_procs,
        "active_window": get_active_window_title(),
    }


def format_status_html(snap: dict[str, Any]) -> str:
    lines = [
        f"<b>📊 Статус ПК — {html.escape(snap['hostname'])}</b>",
        f"ОС: {html.escape(snap['os'])} | Аптайм: {html.escape(snap['uptime'])}",
        "",
        f"<b>CPU:</b> <code>[{make_bar(snap['cpu_total'])}]</code> {snap['cpu_total']:.1f}%"
        + (f" ({snap['cpu_freq_mhz']} МГц)" if snap.get("cpu_freq_mhz") else ""),
        f"Ядер: {snap['cpu_cores_phys']} физ. / {snap['cpu_cores_log']} лог.",
    ]

    if snap.get("cpu_per_core"):
        cores_str = " | ".join(f"C{i}:{v:.0f}%" for i, v in enumerate(snap["cpu_per_core"][:16]))
        lines.append(f"По ядрам: <code>{html.escape(cores_str)}</code>")

    lines.append(
        f"<b>RAM:</b> <code>[{make_bar(snap['ram_percent'])}]</code> {snap['ram_percent']:.1f}% "
        f"({format_bytes(snap['ram_used'])} / {format_bytes(snap['ram_total'])})"
    )

    if snap.get("gpus"):
        lines.append("")
        lines.append("<b>GPU:</b>")
        for g in snap["gpus"]:
            lines.append(f"• {html.escape(g)}")

    if snap.get("battery"):
        bat = snap["battery"]
        state = "⚡ Заряжается" if bat["plugged"] else "🔋 От батареи"
        lines.append(f"<b>Батарея:</b> {bat['percent']}% ({state})")

    lines.append("")
    lines.append("<b>Диски:</b>")
    for d in snap["disks"]:
        lines.append(
            f"• <code>{html.escape(d['mount'])}</code> "
            f"<code>[{make_bar(d['percent'], 8)}]</code> "
            f"своб. {format_bytes(d['free'])} / {format_bytes(d['total'])}"
        )

    if snap.get("active_window"):
        lines.append("")
        lines.append(f"<b>Активное окно:</b> {html.escape(snap['active_window'][:100])}")

    if snap.get("top_procs"):
        lines.append("")
        lines.append("<b>Топ процессов по RAM:</b>")
        for p in snap["top_procs"][:5]:
            lines.append(f"• {html.escape(p['name'])} — {p['ram_mb']:.0f} МБ")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Windows & Processes
# ---------------------------------------------------------------------------
def get_active_window_title() -> str:
    if not IS_WINDOWS:
        return ""
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return "(нет активного окна)"
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return "(без заголовка)"
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        return buf.value.strip() or "(без заголовка)"
    except Exception:
        return "(недоступно)"


def get_top_processes(limit: int = 8) -> list[dict[str, Any]]:
    procs = []
    my_pid = os.getpid()
    for p in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            pid = p.info["pid"]
            name = p.info["name"] or "?"
            mem_info = p.info["memory_info"]
            ram_mb = (mem_info.rss / (1024 * 1024)) if mem_info else 0.0
            is_protected = (pid <= 4) or (pid == my_pid) or (name.lower() in PROTECTED_PROCESSES)
            procs.append(
                {
                    "pid": pid,
                    "name": name,
                    "ram_mb": ram_mb,
                    "protected": is_protected,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    procs.sort(key=lambda item: item["ram_mb"], reverse=True)
    return procs[:limit]


def terminate_user_process(pid: int) -> tuple[bool, str]:
    if pid <= 4 or pid == os.getpid():
        return False, "Нельзя завершать системный или собственный процесс."
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        if name.lower() in PROTECTED_PROCESSES:
            return False, f"Процесс {name} защищён от завершения."
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except psutil.TimeoutExpired:
            proc.kill()
        return True, f"Завершён процесс {name} (PID {pid})."
    except psutil.NoSuchProcess:
        return False, "Процесс уже закрыт."
    except psutil.AccessDenied:
        return False, "Недостаточно прав для завершения процесса."
    except Exception as exc:
        return False, f"Ошибка: {exc}"


def _press_vk(vk: int) -> None:
    if not IS_WINDOWS:
        return
    ctypes.windll.user32.keybd_event(vk, 0, 0, 0)
    time.sleep(0.02)
    ctypes.windll.user32.keybd_event(vk, 0, KEYEVENTF_KEYUP, 0)


def _press_combo(*vks: int) -> None:
    if not IS_WINDOWS:
        return
    for vk in vks:
        ctypes.windll.user32.keybd_event(vk, 0, 0, 0)
        time.sleep(0.02)
    for vk in reversed(vks):
        ctypes.windll.user32.keybd_event(vk, 0, KEYEVENTF_KEYUP, 0)
        time.sleep(0.02)


def minimize_all_windows() -> None:
    _press_combo(VK_LWIN, VK_D)


def close_active_window() -> None:
    _press_combo(VK_MENU, VK_F4)


def media_key(action: str) -> bool:
    mapping = {
        "prev": VK_MEDIA_PREV_TRACK,
        "play": VK_MEDIA_PLAY_PAUSE,
        "next": VK_MEDIA_NEXT_TRACK,
        "stop": VK_MEDIA_STOP,
        "vol_up": VK_VOLUME_UP,
        "vol_down": VK_VOLUME_DOWN,
        "mute": VK_VOLUME_MUTE,
    }
    vk = mapping.get(action)
    if vk is None:
        return False
    _press_vk(vk)
    return True


# ---------------------------------------------------------------------------
# Exact Master Volume Control (pycaw + graceful ctypes fallback)
# ---------------------------------------------------------------------------
def _get_pycaw_volume_interface():
    import comtypes
    from ctypes import POINTER, cast
    from comtypes import CLSCTX_ALL
    from pycaw.pycaw import AudioUtilities, IAudioEndpointVolume

    comtypes.CoInitialize()
    device = AudioUtilities.GetSpeakers()
    if hasattr(device, "EndpointVolume"):
        return device, device.EndpointVolume, comtypes
    interface = device.Activate(IAudioEndpointVolume._iid_, CLSCTX_ALL, None)
    return device, cast(interface, POINTER(IAudioEndpointVolume)), comtypes


def get_volume_state() -> dict[str, Any]:
    """Return {'percent': int|None, 'muted': bool|None, 'device': str, 'exact': bool}."""
    if not IS_WINDOWS:
        return {"percent": None, "muted": None, "device": "N/A", "exact": False}
    comtypes_mod = None
    try:
        device, endpoint, comtypes_mod = _get_pycaw_volume_interface()
        if hasattr(device, "volume_percent"):
            pct = int(round(float(device.volume_percent)))
        else:
            pct = int(round(float(endpoint.GetMasterVolumeLevelScalar()) * 100.0))
        if hasattr(device, "muted"):
            muted = bool(device.muted)
        else:
            muted = bool(endpoint.GetMute())
        dev_name = getattr(device, "FriendlyName", "Динамики")
        return {"percent": max(0, min(100, pct)), "muted": muted, "device": str(dev_name), "exact": True}
    except Exception:
        return {"percent": None, "muted": None, "device": "Системный звук", "exact": False}
    finally:
        if comtypes_mod is not None:
            try:
                comtypes_mod.CoUninitialize()
            except Exception:
                pass


def set_volume_percent(percent: int) -> dict[str, Any]:
    target = max(0, min(100, int(percent)))
    comtypes_mod = None
    try:
        device, endpoint, comtypes_mod = _get_pycaw_volume_interface()
        if hasattr(device, "volume_percent"):
            device.volume_percent = target
        else:
            endpoint.SetMasterVolumeLevelScalar(target / 100.0, None)
        if target > 0:
            if hasattr(device, "muted") and device.muted:
                device.muted = False
            elif endpoint.GetMute():
                endpoint.SetMute(0, None)
    except Exception:
        pass
    finally:
        if comtypes_mod is not None:
            try:
                comtypes_mod.CoUninitialize()
            except Exception:
                pass
    return get_volume_state()


def adjust_volume(delta: int) -> dict[str, Any]:
    state = get_volume_state()
    if state["exact"] and state["percent"] is not None:
        return set_volume_percent(state["percent"] + delta)
    steps = max(1, abs(delta) // 2)
    key = "vol_up" if delta > 0 else "vol_down"
    for _ in range(steps):
        media_key(key)
        time.sleep(0.01)
    return get_volume_state()


def toggle_mute() -> dict[str, Any]:
    comtypes_mod = None
    try:
        device, endpoint, comtypes_mod = _get_pycaw_volume_interface()
        if hasattr(device, "muted"):
            device.muted = not bool(device.muted)
        else:
            endpoint.SetMute(0 if endpoint.GetMute() else 1, None)
    except Exception:
        media_key("mute")
    finally:
        if comtypes_mod is not None:
            try:
                comtypes_mod.CoUninitialize()
            except Exception:
                pass
    return get_volume_state()


def set_mute(muted: bool) -> dict[str, Any]:
    """Explicitly mute or unmute speakers (unlike toggle_mute, never accidentally flips state)."""
    target = bool(muted)
    comtypes_mod = None
    try:
        device, endpoint, comtypes_mod = _get_pycaw_volume_interface()
        if hasattr(device, "muted"):
            device.muted = target
        else:
            endpoint.SetMute(1 if target else 0, None)
    except Exception:
        state = get_volume_state()
        if state["muted"] is not None and bool(state["muted"]) != target:
            media_key("mute")
    finally:
        if comtypes_mod is not None:
            try:
                comtypes_mod.CoUninitialize()
            except Exception:
                pass
    return get_volume_state()


def activate_away_mode() -> dict[str, Any]:
    """One-tap Away mode: mute audio explicitly, send Play/Pause media key, and lock screen."""
    vol = set_mute(True)
    media_key("play")
    lock_pc()
    return {"muted": vol.get("muted"), "percent": vol.get("percent")}


# ---------------------------------------------------------------------------
# Popups, Sound Test, & Thread-Safe TTS Worker
# ---------------------------------------------------------------------------
def show_popup_ok(text: str, title: str = "Сообщение из Telegram") -> None:
    if not IS_WINDOWS:
        return
    flags = MB_OK | MB_ICONINFORMATION | MB_TOPMOST | MB_SETFOREGROUND | MB_SYSTEMMODAL
    ctypes.windll.user32.MessageBoxW(0, text, title, flags)


def show_popup_yes_no(text: str, title: str = "Вопрос из Telegram") -> bool:
    if not IS_WINDOWS:
        return False
    flags = MB_YESNO | MB_ICONQUESTION | MB_TOPMOST | MB_SETFOREGROUND | MB_SYSTEMMODAL
    return ctypes.windll.user32.MessageBoxW(0, text, title, flags) == IDYES


def play_test_chime() -> None:
    if IS_WINDOWS:
        winsound.MessageBeep(winsound.MB_ICONASTERISK)


class TTSWorker:
    """Single-thread SAPI5 worker to prevent pyttsx3 COM deadlocks."""

    def __init__(self) -> None:
        self._queue: queue.Queue[tuple[str, int, float, threading.Event, list[str]]] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def _ensure_started(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._thread = threading.Thread(target=self._loop, name="TTSWorker", daemon=True)
            self._thread.start()

    def _loop(self) -> None:
        com = None
        try:
            import pythoncom
            com = pythoncom
            com.CoInitialize()
        except Exception:
            pass

        import pyttsx3

        engine = None
        while True:
            text, rate, volume, done, err_holder = self._queue.get()
            try:
                if engine is None:
                    engine = pyttsx3.init("sapi5" if IS_WINDOWS else None)
                    # Prefer Russian voice if available
                    try:
                        voices = engine.getProperty("voices") or []
                        for v in voices:
                            blob = f"{getattr(v, 'name', '')} {getattr(v, 'id', '')}".lower()
                            if "russian" in blob or "irina" in blob or "pavel" in blob or "ru-ru" in blob or "ru_ru" in blob:
                                engine.setProperty("voice", v.id)
                                break
                    except Exception:
                        pass
                engine.setProperty("rate", rate)
                engine.setProperty("volume", volume)
                engine.say(text)
                engine.runAndWait()
            except Exception as exc:
                err_holder.append(str(exc))
                engine = None
            finally:
                done.set()

    def speak_sync(self, text: str, rate: int = 175, volume: float = 1.0, timeout: float = 45.0) -> tuple[bool, str]:
        self._ensure_started()
        done = threading.Event()
        err_holder: list[str] = []
        self._queue.put((text, rate, volume, done, err_holder))
        if not done.wait(timeout=timeout):
            return False, "Превышено время ожидания озвучки."
        if err_holder:
            return False, err_holder[0]
        return True, ""


tts_worker = TTSWorker()


def list_tts_voices() -> list[str]:
    try:
        import pyttsx3
        com = None
        try:
            import pythoncom
            com = pythoncom
            com.CoInitialize()
        except Exception:
            pass
        try:
            engine = pyttsx3.init("sapi5" if IS_WINDOWS else None)
            voices = engine.getProperty("voices") or []
            names = [str(getattr(v, "name", getattr(v, "id", "?"))) for v in voices]
            engine.stop()
            return names
        finally:
            if com is not None:
                try:
                    com.CoUninitialize()
                except Exception:
                    pass
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Apps & Safe URL Launcher
# ---------------------------------------------------------------------------
def launch_configured_target(target: str) -> tuple[bool, str]:
    """Launch an entry from user's config.json apps dict."""
    val = target.strip()
    if not val or any(ord(ch) < 32 for ch in val):
        return False, "Пустая или некорректная команда."
    try:
        lower = val.lower()
        if lower.startswith(("http://", "https://", "ms-settings:", "steam://")):
            os.startfile(val)
            return True, f"Открыто: {val}"
        if os.path.exists(val):
            os.startfile(val)
            return True, f"Запущено: {os.path.basename(val)}"
        subprocess.Popen([val], shell=False)
        return True, f"Запущено: {val}"
    except Exception as exc:
        return False, f"Не удалось запустить ({val}): {exc}"


def open_web_url(raw_url: str) -> tuple[bool, str]:
    url = normalize_http_url(raw_url)
    if not url:
        return False, "Некорректная ссылка. Нужен формат http:// или https://."
    try:
        os.startfile(url)
        return True, url
    except Exception as exc:
        return False, str(exc)


# ---------------------------------------------------------------------------
# Power Actions
# ---------------------------------------------------------------------------
def lock_pc() -> None:
    if IS_WINDOWS:
        ctypes.windll.user32.LockWorkStation()


def sleep_pc() -> None:
    if IS_WINDOWS:
        ctypes.windll.powrprof.SetSuspendState(0, 1, 0)


def hibernate_pc() -> None:
    if IS_WINDOWS:
        subprocess.run(["shutdown", "/h"], capture_output=True, check=False)


def reboot_pc(delay_sec: int = 5) -> None:
    subprocess.run(["shutdown", "/r", "/t", str(max(0, delay_sec))], capture_output=True, check=False)


def shutdown_pc(delay_sec: int = 5) -> None:
    subprocess.run(["shutdown", "/s", "/t", str(max(0, delay_sec))], capture_output=True, check=False)


# ---------------------------------------------------------------------------
# Network & Internet Checks ("Чек в инете")
# ---------------------------------------------------------------------------
async def _tcp_probe(host: str, port: int = 443, timeout: float = 4.0) -> dict[str, Any]:
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return {"host": host, "ok": True, "ms": round(elapsed_ms, 1), "error": ""}
    except Exception as exc:
        return {"host": host, "ok": False, "ms": None, "error": str(exc) or exc.__class__.__name__}


def get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "не определён"


def get_windows_system_proxy() -> str | None:
    """Read ProxyServer from Windows registry even if ProxyEnable=0."""
    if not IS_WINDOWS:
        return None
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as key:
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
            val = str(server).strip()
            if not val:
                return None
            # Handle 'http=host:port;https=host:port' format
            if "=" in val:
                parts = dict(p.split("=", 1) for p in val.split(";") if "=" in p)
                val = parts.get("https") or parts.get("http") or ""
            if val and "://" not in val:
                val = "http://" + val
            return val or None
    except Exception:
        return None


async def _probe_one_local_port(port: int, timeout: float = 0.25) -> int | None:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return port
    except Exception:
        return None


async def detect_local_proxy(
    ports: tuple[int, ...] = (7890, 7897, 10809, 10808, 2080, 2081, 8888, 8080, 12334, 20171),
) -> str | None:
    """Probe Windows ProxyServer and common local proxy ports in parallel (<0.3s total)."""
    from urllib.parse import urlparse

    candidate_ports: list[int] = []
    reg_proxy = get_windows_system_proxy()
    if reg_proxy:
        p = urlparse(reg_proxy)
        if p.hostname in ("127.0.0.1", "localhost") and p.port:
            candidate_ports.append(p.port)
    for port in ports:
        if port not in candidate_ports:
            candidate_ports.append(port)

    results = await asyncio.gather(*(_probe_one_local_port(p) for p in candidate_ports))
    for port in results:
        if port is not None:
            return f"http://127.0.0.1:{port}"
    return None


async def check_proxy_alive(proxy_url: str, timeout: float = 1.0) -> bool:
    from urllib.parse import urlparse

    parsed = urlparse(proxy_url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return False
    probe = await _tcp_probe(host, port, timeout=timeout)
    return bool(probe["ok"])


async def probe_telegram_latency_ms(timeout: float = 2.0) -> float | None:
    _, ms = await resolve_best_telegram_ip(timeout=timeout)
    return ms


async def check_internet_health() -> dict[str, Any]:
    targets = [
        ("Cloudflare", "1.1.1.1", 443),
        ("Google DNS", "8.8.8.8", 443),
        ("GitHub", "github.com", 443),
    ]
    probes, (tg_ip, tg_ms) = await asyncio.gather(
        asyncio.gather(*(_tcp_probe(host, port) for _, host, port in targets)),
        resolve_best_telegram_ip(timeout=2.5),
    )
    results = []
    for (label, host, _), probe in zip(targets, probes):
        results.append({"label": label, **probe})
    results.insert(
        2,
        {
            "label": "Telegram API",
            "host": tg_ip or "api.telegram.org",
            "ok": tg_ip is not None,
            "ms": tg_ms,
            "error": "" if tg_ip else "недоступен",
        },
    )

    net = psutil.net_io_counters()
    return {
        "online": any(r["ok"] for r in results),
        "local_ip": get_local_ip(),
        "bytes_sent": net.bytes_sent,
        "bytes_recv": net.bytes_recv,
        "results": results,
    }


def format_internet_health_html(info: dict[str, Any]) -> str:
    status = "🟢 Онлайн" if info["online"] else "🔴 Нет доступа к сети"
    lines = [
        f"<b>🌐 Проверка интернета:</b> {status}",
        f"Локальный IP: <code>{html.escape(info['local_ip'])}</code>",
        f"Трафик с запуска: ⬆ {format_bytes(info['bytes_sent'])} | ⬇ {format_bytes(info['bytes_recv'])}",
        "",
        "<b>Доступность узлов (TCP 443):</b>",
    ]
    for r in info["results"]:
        if r["ok"]:
            lines.append(f"• ✅ {html.escape(r['label'])} (<code>{r['host']}</code>) — <b>{r['ms']} мс</b>")
        else:
            lines.append(f"• ❌ {html.escape(r['label'])} (<code>{r['host']}</code>) — недоступен")
    return "\n".join(lines)


async def get_public_ip_info() -> dict[str, Any]:
    timeout = aiohttp.ClientTimeout(total=8)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        # 1. ipinfo.io
        try:
            async with session.get("https://ipinfo.io/json") as resp:
                if resp.status == 200:
                    d = await resp.json(content_type=None)
                    if d.get("ip"):
                        return {
                            "ok": True,
                            "ip": d.get("ip", "?"),
                            "country": d.get("country", "?"),
                            "city": d.get("city", "?"),
                            "org": d.get("org", "?"),
                            "source": "ipinfo.io",
                        }
        except Exception:
            pass

        # 2. ip-api.com
        try:
            async with session.get("http://ip-api.com/json/?fields=status,country,regionName,city,isp,query") as resp:
                if resp.status == 200:
                    d = await resp.json(content_type=None)
                    if d.get("status") == "success":
                        return {
                            "ok": True,
                            "ip": d.get("query", "?"),
                            "country": d.get("country", "?"),
                            "city": d.get("city", "?"),
                            "org": d.get("isp", "?"),
                            "source": "ip-api.com",
                        }
        except Exception:
            pass

        # 3. ipify fallback (IP only)
        try:
            async with session.get("https://api.ipify.org?format=json") as resp:
                if resp.status == 200:
                    d = await resp.json(content_type=None)
                    if d.get("ip"):
                        return {
                            "ok": True,
                            "ip": d.get("ip", "?"),
                            "country": "—",
                            "city": "—",
                            "org": "—",
                            "source": "ipify.org",
                        }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    return {"ok": False, "error": "Не удалось получить внешний IP."}


async def run_download_speed_test(size_bytes: int = 5_242_880) -> dict[str, Any]:
    url = f"https://speed.cloudflare.com/__down?bytes={size_bytes}"
    timeout = aiohttp.ClientTimeout(total=20)
    downloaded = 0
    t0 = time.perf_counter()
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url) as resp:
                if resp.status != 200:
                    return {"ok": False, "error": f"Сервер вернул HTTP {resp.status}"}
                async for chunk in resp.content.iter_chunked(65536):
                    downloaded += len(chunk)
        elapsed = max(0.001, time.perf_counter() - t0)
        mbps = (downloaded * 8) / (elapsed * 1_000_000)
        mbs = downloaded / (elapsed * 1_048_576)
        return {
            "ok": True,
            "bytes": downloaded,
            "elapsed": round(elapsed, 2),
            "mbps": round(mbps, 2),
            "mbs": round(mbs, 2),
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc) or exc.__class__.__name__}


async def _validate_public_url(raw_url: str) -> tuple[bool, str]:
    """Validate URL scheme and verify host & every resolved IP is globally routable."""
    url = normalize_http_url(raw_url)
    if not url:
        return False, "Некорректный адрес сайта или URL."
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if is_private_or_local_host(host):
        return False, "Локальные и приватные адреса заблокированы из соображений безопасности."
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, host, parsed.port or 443, 0, socket.SOCK_STREAM)
        if not infos:
            return False, "Не удалось разрешить домен."
        for info in infos:
            ip_str = info[4][0]
            if not ipaddress.ip_address(ip_str).is_global:
                return False, "Домен указывает на приватный/локальный IP (заблокировано)."
    except socket.gaierror as exc:
        return False, f"Не удалось разрешить домен: {exc}"
    except Exception as exc:
        return False, f"Ошибка проверки адреса: {exc}"
    return True, url


async def check_url_status(raw_url: str, max_redirects: int = 5) -> dict[str, Any]:
    """Check HTTP status safely with per-hop SSRF validation on every redirect."""
    ok, current_url = await _validate_public_url(raw_url)
    if not ok:
        return {"ok": False, "url": raw_url, "error": current_url}
    start_url = current_url
    timeout = aiohttp.ClientTimeout(total=10)
    t0 = time.perf_counter()
    try:
        async with aiohttp.ClientSession(timeout=timeout, headers={"User-Agent": "featqrem/2.2.0"}) as session:
            for _ in range(max_redirects + 1):
                async with session.get(current_url, allow_redirects=False) as resp:
                    if resp.status in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("Location", "").strip()
                        if not loc:
                            break
                        next_url = urljoin(current_url, loc)
                        hop_ok, checked = await _validate_public_url(next_url)
                        if not hop_ok:
                            return {"ok": False, "url": start_url, "error": f"Редирект заблокирован: {checked}"}
                        current_url = checked
                        continue
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    return {
                        "ok": True,
                        "url": start_url,
                        "final_url": current_url,
                        "status": resp.status,
                        "reason": (resp.reason or "")[:60],
                        "ms": round(elapsed_ms, 1),
                        "server": (resp.headers.get("Server", "—"))[:80],
                    }
            return {"ok": False, "url": start_url, "error": "Слишком много редиректов."}
    except Exception as exc:
        return {"ok": False, "url": start_url, "error": redact_secrets(str(exc) or exc.__class__.__name__)}


def get_network_interfaces_html() -> str:
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    lines = ["<b>📡 Сетевые адаптеры:</b>", ""]
    count = 0
    for name, addr_list in addrs.items():
        st = stats.get(name)
        if not st or not st.isup:
            continue
        ipv4 = [a.address for a in addr_list if a.family == socket.AF_INET and not a.address.startswith("127.")]
        if not ipv4:
            continue
        count += 1
        speed = f"{st.speed} Мбит/с" if st.speed > 0 else "—"
        lines.append(f"• <b>{html.escape(name)}</b>")
        lines.append(f"  IP: <code>{html.escape(', '.join(ipv4))}</code> | Линк: {speed}")
    if count == 0:
        lines.append("Активных сетевых адаптеров с IPv4 не найдено.")
    return "\n".join(lines)
