from __future__ import annotations

import asyncio
import ctypes
import os
import sys
import time
from datetime import datetime

from rich import box
from rich.align import Align
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table
from rich.text import Text

from config import (
    APP_NAME,
    APP_VERSION,
    AppConfig,
    DEFAULT_APPS,
    get_all_config_paths,
    get_config_path,
    is_valid_token_format,
    normalize_proxy_url,
    normalize_token,
    parse_admin_id,
    save_config,
)
from system_ops import (
    EventLog,
    detect_local_proxy,
    verify_telegram_token,
)

BANNER = r"""
  __            _
 / _| ___  __ _| |_ __ _ _ __ ___ _ __ ___
| |_ / _ \/ _` | __/ _` | '__/ _ \ '_ ` _ \
|  _|  __/ (_| | || (_| | | |  __/ | | | | |
|_|  \___|\__,_|\__\__, |_|  \___|_| |_| |_|
                      |_|
"""

LEVEL_STYLE = {
    "OK": "bold bright_green",
    "INFO": "bright_cyan",
    "WARN": "bold bright_yellow",
    "ERR": "bold bright_red",
    "AUTH": "bold magenta",
}

PULSE_FRAMES = ("●", "◉", "○", "◉")


def safe_input(prompt: str = "") -> str | None:
    """Safe input wrapper that never crashes on EOF or Ctrl+C."""
    try:
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        return None


def prepare_windows_console(title: str | None = None) -> None:
    """Enable UTF-8 and ANSI virtual terminal colors in Windows CMD."""
    if os.name != "nt":
        return
    try:
        ctypes.windll.kernel32.SetConsoleCP(65001)
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)
    except Exception:
        pass
    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:
        pass
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    if title:
        try:
            ctypes.windll.kernel32.SetConsoleTitleW(title)
        except Exception:
            pass


def make_console() -> Console:
    return Console(highlight=False, soft_wrap=False)


def clear_screen(console: Console) -> None:
    if sys.stdout.isatty():
        console.clear()


def _on_off(flag: bool) -> str:
    return "[bold bright_green]● ВКЛ[/bold bright_green]" if flag else "[dim]○ ВЫКЛ[/dim]"


def _experimental_summary(cfg: AppConfig) -> tuple[int, str]:
    e = cfg.experimental
    tags: list[str] = []
    if e.fast_jpeg_screenshots:
        tags.append("JPEG")
    if e.lite_screenshot_resize:
        tags.append("1280px")
    if e.extra_power_buttons:
        tags.append("+Питание")
    if e.detailed_cpu_cores:
        tags.append("Ядра CPU")
    if e.confirm_window_actions:
        tags.append("Подтв. Alt+F4")
    if e.auto_detect_proxy:
        tags.append("Автопрокси")
    if e.auto_reconnect:
        tags.append("Автореконнект")
    return len(tags), " · ".join(tags) if tags else "все выключены"


def print_banner(console: Console, tag: str = "Telegram Remote") -> None:
    # Subtle two-tone banner
    lines = BANNER.strip("\n").splitlines()
    palette = ("bright_cyan", "cyan", "bright_blue", "blue", "magenta", "bright_magenta")
    logo = Text()
    for i, line in enumerate(lines):
        logo.append(line + "\n", style=f"bold {palette[min(i, len(palette) - 1)]}")
    subtitle = Text.assemble(
        (f" v{APP_VERSION} ", "bold black on bright_cyan"),
        ("  •  ", "dim"),
        (tag, "bold white"),
        ("  •  ", "dim"),
        ("Local & Open Source", "dim cyan"),
    )
    panel = Panel(
        Align.center(Text.assemble(logo, "\n", subtitle)),
        border_style="bright_cyan",
        box=box.ROUNDED,
        padding=(0, 2),
    )
    console.print(panel)


async def _prompt_token_and_verify(console: Console, cfg: AppConfig, allow_cancel: bool = False) -> bool:
    """Ask for BOT_TOKEN, auto-check Telegram API and local proxy ports."""
    while True:
        hints = []
        if cfg.bot_token:
            hints.append(f"Enter — оставить {rich_escape(cfg.masked_token())}")
        if allow_cancel:
            hints.append("0 — отмена")
        hint_str = f" [dim]({', '.join(hints)})[/dim]" if hints else ""
        console.print(f"[bold bright_cyan]» Токен бота (BOT_TOKEN)[/bold bright_cyan]{hint_str}")
        raw = safe_input("  Токен › ")
        if raw is None:
            return False
        raw_token = raw.strip()
        if allow_cancel and raw_token == "0":
            return False
        if not raw_token and cfg.bot_token:
            token = cfg.bot_token
        else:
            token = normalize_token(raw_token)

        if not is_valid_token_format(token):
            console.print(
                "[bold bright_red]  ✖ Неверный формат токена.[/bold bright_red] "
                "[dim]Пример: 1234567890:ABCdefGHIjklMNOpqrsTUVwxyz...[/dim]\n"
            )
            continue

        # Fast TCP pre-check (<2s) so blocked Telegram in RU never stalls the wizard
        with console.status("[cyan]Проверяю доступ к Telegram API...[/cyan]", spinner="dots"):
            direct_check_task = verify_telegram_token(token, timeout_sec=3.5, proxy_url=cfg.proxy_url or None)
            check = await direct_check_task

        if check["ok"]:
            cfg.bot_token = token
            cfg.bot_username = check["username"]
            cfg.bot_first_name = check["first_name"]
            console.print(
                f"[bold bright_green]  ✔ Токен принят![/bold bright_green] Бот: [bold]@{rich_escape(check['username'])}[/bold] ({rich_escape(check['first_name'])})\n"
            )
            return True

        if check["network_error"]:
            console.print(
                "[bold bright_yellow]  ⚠ api.telegram.org не отвечает напрямую[/bold bright_yellow] "
                "[dim](в РФ нужен VPN или локальный прокси, например Koala Clash).[/dim]"
            )
            detected = None
            if cfg.experimental.auto_detect_proxy and not cfg.proxy_url:
                with console.status("[cyan]Ищу запущенный локальный прокси...[/cyan]", spinner="dots"):
                    detected = await detect_local_proxy()

            if detected:
                console.print(f"  [bright_green]✔ Найден прокси:[/bright_green] [cyan]{rich_escape(detected)}[/cyan]")
                with console.status(f"[cyan]Проверяю через {rich_escape(detected)}...[/cyan]", spinner="dots"):
                    pcheck = await verify_telegram_token(token, timeout_sec=4.0, proxy_url=detected)
                if pcheck["ok"]:
                    cfg.bot_token = token
                    cfg.proxy_url = detected
                    cfg.bot_username = pcheck["username"]
                    cfg.bot_first_name = pcheck["first_name"]
                    console.print(
                        f"[bold bright_green]  ✔ Токен принят через прокси![/bold bright_green] Бот: [bold]@{rich_escape(pcheck['username'])}[/bold]\n"
                    )
                    return True
                console.print(f"  [yellow]⚠ Через {rich_escape(detected)} ошибка:[/yellow] {rich_escape(str(pcheck['error']))}")

            raw_p = safe_input("  HTTP-прокси (например 127.0.0.1:7890, Enter — пропустить) › ")
            raw_proxy = (raw_p or "").strip()
            if raw_proxy:
                proxy_url = normalize_proxy_url(raw_proxy)
                if not proxy_url:
                    console.print("  [bright_red]✖ Некорректный адрес прокси.[/bright_red]\n")
                else:
                    cfg.proxy_url = proxy_url
                    with console.status(f"[cyan]Проверяю через {rich_escape(proxy_url)}...[/cyan]", spinner="dots"):
                        pcheck = await verify_telegram_token(token, timeout_sec=4.0, proxy_url=proxy_url)
                    if pcheck["ok"]:
                        cfg.bot_token = token
                        cfg.bot_username = pcheck["username"]
                        cfg.bot_first_name = pcheck["first_name"]
                        console.print(
                            f"[bold bright_green]  ✔ Токен принят через прокси![/bold bright_green] Бот: [bold]@{rich_escape(pcheck['username'])}[/bold]\n"
                        )
                        return True
                    console.print(f"  [yellow]⚠ Ошибка через прокси:[/yellow] {rich_escape(str(pcheck['error']))}")

            cfg.bot_token = token
            console.print("[yellow]  • Токен сохранён — как включишь VPN/Clash, бот подхватит его сам.[/yellow]\n")
            return True

        console.print(f"[bold bright_red]  ✖ Telegram отклонил токен:[/bold bright_red] {rich_escape(str(check['error']))}\n")


def _prompt_admin_id(console: Console, cfg: AppConfig, allow_cancel: bool = False) -> int | None:
    while True:
        hints = []
        if cfg.admin_id > 0:
            hints.append(f"Enter — оставить {cfg.admin_id}")
        if allow_cancel:
            hints.append("0 — отмена")
        hint_str = f" [dim]({', '.join(hints)})[/dim]" if hints else ""
        console.print(f"[bold bright_cyan]» Твой Telegram ID (ADMIN_ID)[/bold bright_cyan]{hint_str}")
        raw = safe_input("  Admin ID › ")
        if raw is None:
            return None
        raw_id = raw.strip()
        if allow_cancel and raw_id == "0":
            return None
        if not raw_id and cfg.admin_id > 0:
            admin_id = cfg.admin_id
        else:
            admin_id = parse_admin_id(raw_id)

        if admin_id is None:
            console.print("[bold bright_red]  ✖ Нужно положительное число.[/bold bright_red] [dim]Узнай ID через @userinfobot.[/dim]\n")
            continue

        cfg.admin_id = admin_id
        console.print(f"[bold bright_green]  ✔ Admin ID принят:[/bold bright_green] [bold]{admin_id}[/bold]\n")
        return admin_id


async def run_setup_wizard(console: Console, existing: AppConfig | None = None) -> AppConfig:
    """Step 1: BOT_TOKEN -> Step 2: ADMIN_ID -> Save -> return to launch choice menu."""
    clear_screen(console)
    print_banner(console, tag="Быстрая настройка")

    steps = Table.grid(padding=(0, 2))
    steps.add_column(style="bold bright_yellow", width=6)
    steps.add_column(style="white")
    steps.add_row("ШАГ 1", "Вставь токен от [bold cyan]@BotFather[/bold cyan] и нажми [bold bright_green]Enter[/bold bright_green].")
    steps.add_row("ШАГ 2", "Вставь свой Admin ID от [bold cyan]@userinfobot[/bold cyan] и нажми [bold bright_green]Enter[/bold bright_green].")
    steps.add_row("ДАЛЕЕ", "Откроется меню: запуск бота, настройки или [bold magenta]11 — экспериментальные[/bold magenta].")
    console.print(Panel(steps, title="[bold]Как подключить[/bold]", border_style="yellow", box=box.ROUNDED, padding=(0, 1)))
    console.print()

    cfg = existing if existing is not None else AppConfig()

    console.print("[bold bright_blue]━━ Шаг 1 из 2 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold bright_blue]")
    await _prompt_token_and_verify(console, cfg, allow_cancel=False)

    console.print("[bold bright_blue]━━ Шаг 2 из 2 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/bold bright_blue]")
    _prompt_admin_id(console, cfg, allow_cancel=False)

    saved_path = save_config(cfg)
    console.print(f"[dim]  Конфиг сохранён: {rich_escape(str(saved_path))}[/dim]")
    return cfg


def reset_config_file(console: Console) -> AppConfig:
    for path in get_all_config_paths():
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass
    console.print("[bright_yellow]✔ Токен, Admin ID и настройки сброшены.[/bright_yellow]")
    time.sleep(0.6)
    return AppConfig()


async def run_experimental_settings_cli(console: Console, cfg: AppConfig) -> AppConfig:
    """11: Experimental PC-control settings for the Telegram bot."""
    while True:
        clear_screen(console)
        print_banner(console, tag="11 · Экспериментальные настройки")
        exp = cfg.experimental
        count, _ = _experimental_summary(cfg)
        table = Table(
            title=f"Управление ПК через Telegram-бота  [dim](включено {count}/7)[/dim]",
            box=box.ROUNDED,
            border_style="magenta",
            expand=True,
            header_style="bold bright_magenta",
        )
        table.add_column("#", style="bold bright_yellow", width=4, justify="center")
        table.add_column("Функция в боте", style="bold white", min_width=24)
        table.add_column("Статус", width=10, justify="center")
        table.add_column("Что делает на ПК", style="dim")
        table.add_row("1", "Быстрые JPEG-скрины", _on_off(exp.fast_jpeg_screenshots), "Скриншот экрана в JPEG q=82 вместо PNG")
        table.add_row("2", "Сжатие до 1280px", _on_off(exp.lite_screenshot_resize), "Уменьшает 4K/2K скрины для быстрой отправки")
        table.add_row("3", "Расширенное питание", _on_off(exp.extra_power_buttons), "Кнопки «Гибернация» и «Отмена таймера» в меню")
        table.add_row("4", "Загрузка по ядрам CPU", _on_off(exp.detailed_cpu_cores), "Показывает % по каждому ядру в /status")
        table.add_row("5", "Подтверждать Alt+F4", _on_off(exp.confirm_window_actions), "Спрашивает Да/Нет перед закрытием окна")
        table.add_row("6", "Автопоиск HTTP-прокси", _on_off(exp.auto_detect_proxy), "Ищет локальный Clash/v2ray при запуске")
        table.add_row("7", "Автопереподключение", _on_off(exp.auto_reconnect), "Сам переподключается при обрыве интернета")
        console.print(table)
        console.print(
            Align.center(
                Text.from_markup(
                    "[bold bright_yellow][1-7][/bold bright_yellow] Переключить    "
                    "[bold bright_green][A][/bold bright_green] Вкл. все    "
                    "[bold dim][D][/bold dim] Выкл. все    "
                    "[bold cyan][0 / Enter][/bold cyan] Назад"
                )
            )
        )
        raw = safe_input("\nВыбор › ")
        if raw is None:
            break
        choice = raw.strip().lower()
        if choice == "1":
            exp.fast_jpeg_screenshots = not exp.fast_jpeg_screenshots
        elif choice == "2":
            exp.lite_screenshot_resize = not exp.lite_screenshot_resize
        elif choice == "3":
            exp.extra_power_buttons = not exp.extra_power_buttons
        elif choice == "4":
            exp.detailed_cpu_cores = not exp.detailed_cpu_cores
        elif choice == "5":
            exp.confirm_window_actions = not exp.confirm_window_actions
        elif choice == "6":
            exp.auto_detect_proxy = not exp.auto_detect_proxy
        elif choice == "7":
            exp.auto_reconnect = not exp.auto_reconnect
        elif choice in ("a", "ф"):
            exp.fast_jpeg_screenshots = True
            exp.lite_screenshot_resize = True
            exp.extra_power_buttons = True
            exp.detailed_cpu_cores = True
            exp.confirm_window_actions = True
            exp.auto_detect_proxy = True
            exp.auto_reconnect = True
        elif choice in ("d", "в"):
            exp.fast_jpeg_screenshots = False
            exp.lite_screenshot_resize = False
            exp.extra_power_buttons = False
            exp.detailed_cpu_cores = False
            exp.confirm_window_actions = False
            exp.auto_detect_proxy = False
            exp.auto_reconnect = False
        elif choice in ("0", ""):
            break
        save_config(cfg)
    return cfg


async def run_settings_menu(console: Console, cfg: AppConfig) -> tuple[AppConfig, bool]:
    """Numbered settings menu 1..11 (11 = Experimental settings). Returns (cfg, should_restart_bot)."""
    needs_restart = False
    while True:
        clear_screen(console)
        print_banner(console, tag="Настройки 1–11")
        exp_count, _ = _experimental_summary(cfg)
        table = Table(
            box=box.ROUNDED,
            border_style="cyan",
            expand=True,
            header_style="bold bright_cyan",
        )
        table.add_column("#", style="bold bright_yellow", width=4, justify="center")
        table.add_column("Пункт", style="bold white", min_width=28)
        table.add_column("Текущее значение", style="cyan")
        a = cfg.alerts
        table.add_row("1", "Токен бота (BOT_TOKEN)", rich_escape(cfg.masked_token()))
        table.add_row("2", "Admin ID (ADMIN_ID)", str(cfg.admin_id) if cfg.admin_id > 0 else "[red]не задан[/red]")
        table.add_row("3", "HTTP-прокси", rich_escape(cfg.proxy_url) if cfg.proxy_url else "[dim]нет[/dim]")
        table.add_section()
        table.add_row("4", "Уведомление о запуске", _on_off(a.startup_notify))
        table.add_row("5", "Алерт нагрузки CPU", f"{_on_off(a.cpu_alert_enabled)} [dim](> {a.cpu_threshold}%)[/dim]")
        table.add_row("6", "Алерт нагрузки RAM", f"{_on_off(a.ram_alert_enabled)} [dim](> {a.ram_threshold}%)[/dim]")
        table.add_row("7", "Алерт батареи", f"{_on_off(a.battery_alert_enabled)} [dim](< {a.battery_threshold}%)[/dim]")
        table.add_section()
        table.add_row("8", "Озвучка TTS", f"скорость {cfg.tts_rate}, громкость {int(cfg.tts_volume * 100)}%")
        table.add_row("9", "Звук и задержка скрина", f"шаг {cfg.volume_step}%, задержка {cfg.screenshot_delay_sec} сек")
        table.add_row("10", "Программы быстрого запуска", f"{len(cfg.apps)} шт.")
        table.add_section()
        table.add_row(
            "11",
            "[bold bright_magenta]Экспериментальные настройки[/bold bright_magenta]",
            f"[bright_magenta]Управление ПК ({exp_count}/7) →[/bright_magenta]",
        )
        console.print(table)
        console.print(
            Align.center(
                Text.from_markup(
                    "[bold bright_yellow][1-11][/bold bright_yellow] Выбрать пункт    "
                    "[bold cyan][0 / Enter][/bold cyan] Назад"
                )
            )
        )
        raw = safe_input("\nВыбор › ")
        if raw is None:
            break
        choice = raw.strip()

        if choice == "1":
            console.print()
            if await _prompt_token_and_verify(console, cfg, allow_cancel=True):
                save_config(cfg)
                needs_restart = True
                time.sleep(0.4)
        elif choice == "2":
            console.print()
            if _prompt_admin_id(console, cfg, allow_cancel=True) is not None:
                save_config(cfg)
                time.sleep(0.4)
        elif choice == "3":
            console.print("\n[bold]HTTP-прокси:[/bold] адрес ([cyan]http://127.0.0.1:7890[/cyan]), [bold]auto[/bold] — автопоиск, [bold]-[/bold] — отключить.")
            raw_p = safe_input("  Прокси › ")
            if raw_p is None:
                continue
            val = raw_p.strip()
            if val == "-":
                cfg.proxy_url = ""
                save_config(cfg)
                needs_restart = True
                console.print("[yellow]  Прокси отключён.[/yellow]")
            elif val.lower() == "auto":
                with console.status("[cyan]Ищу локальный прокси...[/cyan]", spinner="dots"):
                    found = await detect_local_proxy()
                if found:
                    cfg.proxy_url = found
                    save_config(cfg)
                    needs_restart = True
                    console.print(f"[bright_green]  ✔ Найден и сохранён: {rich_escape(found)}[/bright_green]")
                else:
                    console.print("[yellow]  Локальный прокси не найден.[/yellow]")
            elif val:
                norm = normalize_proxy_url(val)
                if norm:
                    cfg.proxy_url = norm
                    save_config(cfg)
                    needs_restart = True
                    console.print(f"[bright_green]  ✔ Сохранено: {rich_escape(norm)}[/bright_green]")
                else:
                    console.print("[bright_red]  ✖ Некорректный адрес.[/bright_red]")
            time.sleep(0.7)
        elif choice == "4":
            a.startup_notify = not a.startup_notify
            save_config(cfg)
        elif choice == "5":
            a.cpu_alert_enabled = not a.cpu_alert_enabled
            if a.cpu_alert_enabled:
                p = safe_input(f"  Порог CPU % (Enter — {a.cpu_threshold}) › ")
                if p and p.strip().isdigit():
                    a.cpu_threshold = max(50, min(99, int(p.strip())))
            save_config(cfg)
        elif choice == "6":
            a.ram_alert_enabled = not a.ram_alert_enabled
            if a.ram_alert_enabled:
                p = safe_input(f"  Порог RAM % (Enter — {a.ram_threshold}) › ")
                if p and p.strip().isdigit():
                    a.ram_threshold = max(50, min(99, int(p.strip())))
            save_config(cfg)
        elif choice == "7":
            a.battery_alert_enabled = not a.battery_alert_enabled
            if a.battery_alert_enabled:
                p = safe_input(f"  Порог батареи % (Enter — {a.battery_threshold}) › ")
                if p and p.strip().isdigit():
                    a.battery_threshold = max(5, min(50, int(p.strip())))
            save_config(cfg)
        elif choice == "8":
            r_raw = safe_input(f"  Скорость TTS 80-300 (Enter — {cfg.tts_rate}) › ")
            v_raw = safe_input(f"  Громкость TTS 10-100% (Enter — {int(cfg.tts_volume * 100)}) › ")
            if r_raw and r_raw.strip().isdigit():
                cfg.tts_rate = max(80, min(300, int(r_raw.strip())))
            if v_raw and v_raw.strip().isdigit():
                cfg.tts_volume = max(0.1, min(1.0, int(v_raw.strip()) / 100.0))
            save_config(cfg)
        elif choice == "9":
            st_raw = safe_input(f"  Шаг громкости 2-25% (Enter — {cfg.volume_step}) › ")
            d_raw = safe_input(f"  Задержка скрина 1-30 сек (Enter — {cfg.screenshot_delay_sec}) › ")
            if st_raw and st_raw.strip().isdigit():
                cfg.volume_step = max(2, min(25, int(st_raw.strip())))
            if d_raw and d_raw.strip().isdigit():
                cfg.screenshot_delay_sec = max(1, min(30, int(d_raw.strip())))
            save_config(cfg)
        elif choice == "10":
            manage_apps_cli(console, cfg)
        elif choice == "11":
            await run_experimental_settings_cli(console, cfg)
        elif choice in ("0", ""):
            save_config(cfg)
            break
    return cfg, needs_restart


def manage_apps_cli(console: Console, cfg: AppConfig) -> AppConfig:
    """Interactive CMD menu for managing quick-launch apps in the Telegram bot."""
    while True:
        clear_screen(console)
        print_banner(console, tag="10 · Программы быстрого запуска")
        table = Table(box=box.ROUNDED, border_style="cyan", expand=True, header_style="bold bright_cyan")
        table.add_column("#", style="bold bright_yellow", width=4, justify="center")
        table.add_column("Название кнопки", style="bold white")
        table.add_column("Команда / путь / URL", style="dim cyan")
        keys = list(cfg.apps.keys())
        if not keys:
            table.add_row("—", "[dim]Список пуст[/dim]", "")
        else:
            for idx, name in enumerate(keys, start=1):
                table.add_row(str(idx), rich_escape(name), rich_escape(cfg.apps[name]))
        console.print(table)
        console.print(
            Align.center(
                Text.from_markup(
                    "[bold bright_yellow][1][/bold bright_yellow] Добавить    "
                    "[bold bright_yellow][2][/bold bright_yellow] Удалить    "
                    "[bold bright_yellow][3][/bold bright_yellow] По умолчанию    "
                    "[bold cyan][0 / Enter][/bold cyan] Назад"
                )
            )
        )
        raw = safe_input("\nВыбор › ")
        if raw is None:
            break
        choice = raw.strip()
        if choice == "1":
            name = (safe_input("  Название кнопки › ") or "").strip()
            target = (safe_input("  Путь к .exe, команда или URL › ") or "").strip()
            if name and target:
                cfg.apps[name] = target
                save_config(cfg)
                console.print(f"[bright_green]  ✔ Добавлено: {rich_escape(name)}[/bright_green]")
                time.sleep(0.5)
        elif choice == "2":
            num = (safe_input("  Номер для удаления › ") or "").strip()
            if num.isdigit() and 1 <= int(num) <= len(keys):
                removed = keys[int(num) - 1]
                del cfg.apps[removed]
                save_config(cfg)
                console.print(f"[yellow]  Удалено: {rich_escape(removed)}[/yellow]")
                time.sleep(0.5)
        elif choice == "3":
            if Confirm.ask("Восстановить стандартный список программ?", default=False):
                cfg.apps = dict(DEFAULT_APPS)
                save_config(cfg)
        elif choice in ("0", ""):
            break
    return cfg


async def run_home_menu(console: Console, cfg: AppConfig) -> tuple[str, AppConfig]:
    """Post-setup choice menu: explicitly ask whether to start TG bot, open settings, 11 experimental, or reset."""
    while True:
        clear_screen(console)
        print_banner(console, tag="Главное меню")

        bot_label = f"@{rich_escape(cfg.bot_username)}" if cfg.bot_username else rich_escape(cfg.masked_token())
        exp_count, exp_chips = _experimental_summary(cfg)
        summary = Table.grid(expand=True, padding=(0, 2))
        summary.add_column(ratio=1)
        summary.add_column(ratio=1)
        summary.add_row(
            f"[bold]Бот:[/bold] [bright_cyan]{bot_label}[/bright_cyan]",
            f"[bold]Admin ID:[/bold] [bright_yellow]{cfg.admin_id}[/bright_yellow]",
        )
        summary.add_row(
            f"[bold]Прокси:[/bold] [dim]{rich_escape(cfg.proxy_url) if cfg.proxy_url else 'нет'}[/dim]",
            f"[bold]Эксперим.:[/bold] [bright_magenta]{exp_count}/7[/bright_magenta] [dim]({rich_escape(exp_chips)})[/dim]",
        )
        console.print(Panel(summary, title="[bold]Конфиг готов[/bold]", border_style="bright_green", box=box.ROUNDED))

        menu = Table(box=box.ROUNDED, border_style="cyan", expand=True, show_header=False)
        menu.add_column("#", style="bold bright_yellow", width=6, justify="center")
        menu.add_column("Действие", style="bold white")
        menu.add_column("Описание", style="dim", justify="right")
        menu.add_row("1", "[bold bright_green]Запустить Telegram-бота[/bold bright_green]", "перейти к управлению ПК из ТГ")
        menu.add_row("2", "Настройки (пункты 1–11)", "токен, ID, прокси, алерты, TTS")
        menu.add_row("11", "[bold bright_magenta]Экспериментальные настройки[/bold bright_magenta]", f"включено {exp_count}/7")
        menu.add_section()
        menu.add_row("3", "[bright_yellow]Сбросить токен и Admin ID[/bright_yellow]", "начать настройку заново")
        menu.add_row("0", "[bright_red]Выход[/bright_red]", "закрыть featqrem")
        console.print(menu)

        raw = safe_input("\nВыбор (1 / 2 / 11 / 3 / 0) › ")
        if raw is None:
            return "quit", cfg
        choice = raw.strip()
        if choice == "1":
            return "start", cfg
        elif choice == "2":
            cfg, _ = await run_settings_menu(console, cfg)
        elif choice == "11":
            cfg = await run_experimental_settings_cli(console, cfg)
        elif choice == "3":
            if Confirm.ask("Сбросить токен, Admin ID и все настройки?", default=True):
                cfg = reset_config_file(console)
                return "reconfigure", cfg
        elif choice == "0":
            return "quit", cfg


def render_dashboard(
    cfg: AppConfig,
    log: EventLog,
    started_at: datetime,
    online: bool,
    tick: int = 0,
) -> Panel:
    """Minimal sleek status console while Telegram bot runs (no redundant local PC controls)."""
    uptime = str(datetime.now() - started_at).split(".")[0]
    bot_label = f"@{rich_escape(cfg.bot_username)}" if cfg.bot_username else rich_escape(cfg.masked_token())
    dot = PULSE_FRAMES[tick % len(PULSE_FRAMES)]
    if online:
        status_badge = f"[bold bright_green]{dot} ОНЛАЙН[/bold bright_green]"
        border_col = "bright_cyan"
    else:
        status_badge = f"[bold bright_yellow]{dot} ПОДКЛЮЧЕНИЕ...[/bold bright_yellow]"
        border_col = "yellow"

    exp_count, exp_chips = _experimental_summary(cfg)

    info = Table.grid(expand=True, padding=(0, 2))
    info.add_column(ratio=1)
    info.add_column(ratio=1)
    info.add_row(
        f"[bold]Статус:[/bold] {status_badge}",
        f"[bold]Аптайм:[/bold] [bright_cyan]{uptime}[/bright_cyan]",
    )
    info.add_row(
        f"[bold]Бот:[/bold] [bright_cyan]{bot_label}[/bright_cyan]",
        f"[bold]Admin ID:[/bold] [bright_yellow]{cfg.admin_id}[/bright_yellow]",
    )
    info.add_row(
        f"[bold]Команд из ТГ:[/bold] [bright_green]{log.commands_handled}[/bright_green]",
        f"[bold]Чужих заблокировано:[/bold] [magenta]{log.unauthorized_blocked}[/magenta]",
    )
    info.add_row(
        f"[bold]Прокси:[/bold] [dim]{rich_escape(cfg.proxy_url) if cfg.proxy_url else 'нет'}[/dim]",
        f"[bold]Эксперим.:[/bold] [bright_magenta]{exp_count}/7[/bright_magenta] [dim]({rich_escape(exp_chips)})[/dim]",
    )

    log_table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_header=True,
        header_style="bold dim white",
        padding=(0, 1),
    )
    log_table.add_column("Время", width=9, style="dim")
    log_table.add_column("Тип", width=5, justify="center")
    log_table.add_column("Модуль", width=6, style="dim cyan")
    log_table.add_column("Событие", overflow="fold")

    entries = log.recent(10)
    if not entries:
        log_table.add_row("—", "[dim]INFO[/dim]", "BOT", "[dim]Бот работает. Управляй ПК из Telegram.[/dim]")
    else:
        for e in entries:
            style = LEVEL_STYLE.get(e.level, "white")
            log_table.add_row(
                e.timestamp,
                f"[{style}]{e.level}[/{style}]",
                rich_escape(e.source),
                rich_escape(e.message),
            )

    controls = Text.from_markup(
        "[bold bright_cyan][O][/bold bright_cyan] Настройки (1-11)    "
        "[bold bright_yellow][R][/bold bright_yellow] Сбросить токен/ID    "
        "[bold bright_red][Q][/bold bright_red] Остановить и выйти"
    )

    header = Text.assemble(
        (f" {APP_NAME} ", "bold black on bright_cyan"),
        (f" v{APP_VERSION} ", "bold white"),
        ("  •  Telegram-бот активен", "dim cyan"),
    )

    outer = Table.grid(expand=True, padding=(0, 0))
    outer.add_row(Align.center(header))
    outer.add_row(Panel(info, title="[bold]Статус бота[/bold]", border_style="cyan", box=box.ROUNDED))
    outer.add_row(Panel(log_table, title="[bold]Лог Telegram-бота[/bold]", border_style="blue", box=box.ROUNDED))
    outer.add_row(Align.center(controls))

    return Panel(outer, border_style=border_col, box=box.DOUBLE, padding=(0, 1))
