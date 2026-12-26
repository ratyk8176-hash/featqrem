from __future__ import annotations

import argparse
import asyncio
import os
import socket
import sys
from datetime import datetime

from rich.live import Live

from bot import AppContext, build_bot_and_dispatcher, monitor_loop, register_bot_commands
from config import APP_NAME, APP_VERSION, AppConfig, get_app_dir, get_config_path, load_config, redact_secrets, save_config
from system_ops import (
    EventLog,
    check_proxy_alive,
    detect_local_proxy,
    resolve_best_telegram_ip,
    verify_telegram_token,
)
from ui import (
    clear_screen,
    make_console,
    prepare_windows_console,
    print_banner,
    render_dashboard,
    reset_config_file,
    run_home_menu,
    run_settings_menu,
    run_setup_wizard,
)


def poll_hotkey() -> str | None:
    """Non-blocking single keypress reader for Windows CMD."""
    if os.name != "nt" or not sys.stdin.isatty():
        return None
    try:
        import msvcrt

        if msvcrt.kbhit():
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):
                if msvcrt.kbhit():
                    msvcrt.getwch()
                return None
            return ch.lower()
    except Exception:
        return None
    return None


async def _wait_with_hotkeys(seconds: float) -> str | None:
    """Interruptible sleep so [Q]/[O]/[R] respond instantly during reconnect backoff."""
    deadline = asyncio.get_running_loop().time() + seconds
    while asyncio.get_running_loop().time() < deadline:
        key = poll_hotkey()
        if key in ("q", "й"):
            return "quit"
        if key in ("r", "к"):
            return "reconfigure"
        if key in ("o", "щ", "m", "ь"):
            return "settings"
        await asyncio.sleep(0.15)
    return None


async def _fast_check_tg_access(cfg: AppConfig, log: EventLog) -> tuple[bool, bool, str | None]:
    """Return (reachable, proxy_changed, best_direct_ip). Finishes in <=2s."""
    # 1. If proxy configured, verify it's actually listening
    if cfg.proxy_url:
        if await check_proxy_alive(cfg.proxy_url, timeout=0.8):
            return True, False, None
        log.add("WARN", "NET", f"Прокси {cfg.proxy_url} не запущен (проверь Clash/VPN)")
        return False, False, None

    # 2. Check direct Telegram Bot API IPs (handles stale DNS!) & local proxy ports in parallel
    ip_task = resolve_best_telegram_ip(timeout=2.0)
    proxy_task = detect_local_proxy() if cfg.experimental.auto_detect_proxy else asyncio.sleep(0, result=None)
    (best_ip, best_ms), found_proxy = await asyncio.gather(ip_task, proxy_task)

    if best_ip is not None:
        log.add("OK", "NET", f"Telegram API доступен ({best_ip}, {best_ms:.0f} мс)")
        return True, False, best_ip

    if found_proxy:
        pcheck = await verify_telegram_token(cfg.bot_token, timeout_sec=3.0, proxy_url=found_proxy)
        if pcheck["ok"]:
            cfg.proxy_url = found_proxy
            cfg.bot_username = pcheck["username"]
            cfg.bot_first_name = pcheck["first_name"]
            save_config(cfg)
            log.add("OK", "NET", f"Автоподключён локальный прокси {found_proxy}")
            return True, True, None
        if not pcheck["network_error"]:
            log.add("ERR", "BOT", f"Токен отклонён: {pcheck['error']}")
            return False, False, None

    return False, False, None


async def run_bot_session(
    console,
    cfg: AppConfig,
    log: EventLog,
    skip_initial_verify: bool = False,
    send_startup_notify: bool = True,
) -> str:
    """Instant-startup Telegram bot console. Automatically picks working Telegram Bot API IP."""
    ctx = AppContext(cfg=cfg, log=log)
    interactive = sys.stdout.isatty() and sys.stdin.isatty()

    reachable, _, best_ip = await _fast_check_tg_access(cfg, log)
    if reachable and not skip_initial_verify:
        check = await verify_telegram_token(
            cfg.bot_token,
            timeout_sec=5.0,
            proxy_url=cfg.proxy_url or None,
            preferred_ip=best_ip,
        )
        if check["ok"]:
            if cfg.bot_username != check["username"] or cfg.bot_first_name != check["first_name"]:
                cfg.bot_username = check["username"]
                cfg.bot_first_name = check["first_name"]
                save_config(cfg)
            log.add("OK", "BOT", f"Подтверждён бот @{cfg.bot_username}")
        elif not check["network_error"]:
            log.add("ERR", "BOT", f"Токен отклонён: {check['error']}")
            console.print(f"[bold red]✖ Telegram отклонил токен:[/bold red] {check['error']}")
            await asyncio.sleep(1.5)
            return "reconfigure"
        else:
            reachable = False

    if not reachable:
        log.add("WARN", "NET", "Telegram недоступен (включи Clash/VPN или проверь сеть)")

    bot, dp = build_bot_and_dispatcher(ctx, preferred_tg_ip=best_ip)
    stop_event = asyncio.Event()
    next_action = "quit"
    polling_task: asyncio.Task | None = None
    monitor_task: asyncio.Task | None = None
    init_task: asyncio.Task | None = None

    async def _init_and_start_polling() -> None:
        nonlocal polling_task, monitor_task
        if polling_task is not None and not polling_task.done():
            return
        try:
            await asyncio.wait_for(register_bot_commands(bot), timeout=6.0)
            ctx.online = True
            log.add("OK", "BOT", f"Бот {APP_NAME} ОНЛАЙН (@{cfg.bot_username or 'bot'})")
            if send_startup_notify and cfg.alerts.startup_notify:
                try:
                    await asyncio.wait_for(
                        bot.send_message(
                            cfg.admin_id,
                            f"🟢 <b>{APP_NAME} v{APP_VERSION} запущен</b>\n"
                            f"ПК: <code>{socket.gethostname()}</code>\n"
                            f"Время: {datetime.now().strftime('%H:%M:%S')}\n"
                            "Отправь /start для открытия меню.",
                        ),
                        timeout=6.0,
                    )
                    log.add("OK", "BOT", "Отправлено уведомление о запуске")
                except Exception as exc:
                    log.add("WARN", "BOT", f"Напиши боту /start в Telegram ({redact_secrets(str(exc), (cfg.bot_token,))})")
            polling_task = asyncio.create_task(
                dp.start_polling(
                    bot,
                    handle_signals=False,
                    allowed_updates=["message", "callback_query"],
                )
            )
            monitor_task = asyncio.create_task(monitor_loop(bot, ctx, stop_event))
        except Exception as exc:
            ctx.online = False
            log.add("WARN", "NET", f"Не удалось подключиться к Telegram: {redact_secrets(str(exc), (cfg.bot_token,))}")

    # Start immediately ONLY if reachable; otherwise open dashboard instantaneously and watch for VPN/Clash!
    if reachable:
        init_task = asyncio.create_task(_init_and_start_polling())

    pending_settings = False
    last_check_ts = asyncio.get_running_loop().time()
    tick = 0
    check_in_progress = False

    async def _bg_recheck() -> None:
        nonlocal check_in_progress, next_action, init_task
        if check_in_progress:
            return
        check_in_progress = True
        try:
            ok, proxy_changed, new_ip = await _fast_check_tg_access(cfg, log)
            if proxy_changed or (new_ip and new_ip != best_ip):
                next_action = "restart"
                stop_event.set()
                return
            if ok and (polling_task is None or polling_task.done()):
                init_task = asyncio.create_task(_init_and_start_polling())
        finally:
            check_in_progress = False

    try:
        if interactive:
            while not stop_event.is_set():
                with Live(
                    render_dashboard(cfg, log, ctx.started_at, ctx.online, tick),
                    console=console,
                    refresh_per_second=4,
                    screen=True,
                ) as live:
                    while not stop_event.is_set():
                        tick += 1
                        now_m = asyncio.get_running_loop().time()
                        # Auto-detect the moment user turns on VPN/Koala Clash (every 5 sec while offline!)
                        if not ctx.online and not check_in_progress and (now_m - last_check_ts) >= 5.0:
                            last_check_ts = now_m
                            asyncio.create_task(_bg_recheck())

                        live.update(render_dashboard(cfg, log, ctx.started_at, ctx.online, tick))
                        key = poll_hotkey()
                        if key in ("q", "й"):
                            next_action = "quit"
                            stop_event.set()
                            break
                        elif key in ("r", "к"):
                            next_action = "reconfigure"
                            stop_event.set()
                            break
                        elif key in ("o", "щ", "m", "ь"):
                            pending_settings = True
                            break

                        if polling_task is not None and polling_task.done():
                            exc = polling_task.exception()
                            if exc is not None:
                                log.add("ERR", "BOT", f"Polling ошибка: {exc}")
                                ctx.online = False
                                if cfg.experimental.auto_reconnect:
                                    next_action = "restart"
                                    stop_event.set()
                                    break
                        await asyncio.sleep(0.25)

                if pending_settings:
                    pending_settings = False
                    cfg, needs_restart = await run_settings_menu(console, cfg)
                    if needs_restart:
                        next_action = "restart"
                        stop_event.set()
                        break
        else:
            console.print(f"[green]{APP_NAME} v{APP_VERSION} запущен.[/green]")
            if reachable:
                await _init_and_start_polling()
                if polling_task is not None:
                    await polling_task
    except KeyboardInterrupt:
        next_action = "quit"
    finally:
        stop_event.set()
        try:
            await dp.stop_polling()
        except Exception:
            pass
        for task in (init_task, polling_task, monitor_task):
            if task is not None and not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
        try:
            await bot.session.close()
        except Exception:
            pass
    return next_action


async def async_main() -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} v{APP_VERSION}")
    parser.add_argument("--setup", action="store_true", help="Сбросить и заново ввести токен и Admin ID")
    parser.add_argument("--settings", action="store_true", help="Открыть меню настроек (пункты 1-11)")
    args = parser.parse_args()

    prepare_windows_console(f"{APP_NAME} v{APP_VERSION} — Telegram-бот")
    console = make_console()

    just_verified = False
    cfg = load_config()
    if args.setup:
        cfg = reset_config_file(console)
        cfg = await run_setup_wizard(console, existing=cfg)
        just_verified = True
    elif args.settings:
        if cfg is None:
            cfg = AppConfig()
        cfg, _ = await run_settings_menu(console, cfg)
        if not cfg.is_configured():
            cfg = await run_setup_wizard(console, existing=cfg)
            just_verified = True
    elif cfg is None or not cfg.is_configured():
        cfg = await run_setup_wizard(console, existing=cfg)
        just_verified = True

    log = EventLog(log_path=get_app_dir() / "logs" / "featqrem.log")
    startup_notified = False

    try:
        while True:
            choice, cfg = await run_home_menu(console, cfg)
            if choice == "quit":
                break
            if choice == "reconfigure":
                cfg = await run_setup_wizard(console, existing=cfg)
                just_verified = True
                startup_notified = False
                continue
            if choice == "start":
                backoff = 2.0
                while True:
                    action = await run_bot_session(
                        console,
                        cfg,
                        log,
                        skip_initial_verify=just_verified,
                        send_startup_notify=not startup_notified,
                    )
                    just_verified = False
                    startup_notified = True
                    if action == "restart":
                        log.add("INFO", "NET", f"Переподключение через {int(backoff)} сек...")
                        hk = await _wait_with_hotkeys(backoff)
                        backoff = min(30.0, backoff * 1.8)
                        if hk == "quit":
                            action = "quit"
                            break
                        if hk == "reconfigure":
                            action = "reconfigure"
                        elif hk == "settings":
                            cfg, _ = await run_settings_menu(console, cfg)
                            backoff = 2.0
                            continue
                        else:
                            continue
                    if action == "reconfigure":
                        cfg = reset_config_file(console)
                        cfg = await run_setup_wizard(console, existing=cfg)
                        just_verified = True
                        startup_notified = False
                    break
                if action == "quit":
                    break
    finally:
        log.close()

    clear_screen(console)
    print_banner(console)
    console.print(f"[bold green]✔ {APP_NAME} остановлен.[/bold green] Конфиг: [cyan]{get_config_path()}[/cyan]")
    return 0


def main() -> None:
    try:
        code = asyncio.run(async_main())
    except KeyboardInterrupt:
        code = 0
    sys.exit(code)


if __name__ == "__main__":
    main()
