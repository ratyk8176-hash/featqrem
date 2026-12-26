from __future__ import annotations

import asyncio
import html
import socket
import time
from collections import deque
from datetime import datetime
from typing import Any, Awaitable, Callable

from aiogram import BaseMiddleware, Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    BotCommand,
    BotCommandScopeAllPrivateChats,
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
    TelegramObject,
)

from config import APP_NAME, APP_VERSION, AppConfig, normalize_http_url, redact_secrets, save_config
from system_ops import (
    EventLog,
    ShutdownTimer,
    TelegramFallbackResolver,
    activate_away_mode,
    adjust_volume,
    capture_screenshot,
    check_internet_health,
    check_url_status,
    close_active_window,
    collect_status_snapshot,
    format_bytes,
    format_internet_health_html,
    format_status_html,
    get_active_window_title,
    get_network_interfaces_html,
    get_public_ip_info,
    get_top_processes,
    get_volume_state,
    hibernate_pc,
    launch_configured_target,
    list_monitors,
    list_tts_voices,
    lock_pc,
    media_key,
    minimize_all_windows,
    open_web_url,
    play_test_chime,
    reboot_pc,
    run_download_speed_test,
    set_volume_percent,
    show_popup_ok,
    show_popup_yes_no,
    shutdown_pc,
    terminate_user_process,
    toggle_mute,
    tts_worker,
    sleep_pc,
)


class InputState(StatesGroup):
    waiting_popup_text = State()
    waiting_question_text = State()
    waiting_tts_text = State()
    waiting_open_url = State()
    waiting_check_url = State()
    waiting_timer_minutes = State()


class AppContext:
    def __init__(self, cfg: AppConfig, log: EventLog) -> None:
        self.cfg = cfg
        self.log = log
        self.timer = ShutdownTimer()
        self.online = False
        self.started_at = datetime.now()


def _parse_int_arg(data: str | None, sep: str = ":") -> int | None:
    if not data or sep not in data:
        return None
    raw = data.split(sep, 1)[1].strip()
    if raw.startswith("-"):
        return int(raw) if raw[1:].isdigit() else None
    return int(raw) if raw.isdigit() else None


class AdminOnlyMiddleware(BaseMiddleware):
    """Strictly allow only private chats from ADMIN_ID, with anti-spam rate limiting."""

    MAX_ACTIONS_PER_WINDOW = 20
    WINDOW_SEC = 10.0
    MAX_AUTH_LOGS_PER_MIN = 5

    def __init__(self, ctx: AppContext) -> None:
        self.ctx = ctx
        self._action_times: deque[float] = deque()
        self._auth_log_times: deque[float] = deque()

    def _is_private_chat(self, event: TelegramObject) -> bool:
        chat = getattr(event, "chat", None)
        if chat is None:
            msg = getattr(event, "message", None)
            chat = getattr(msg, "chat", None) if msg is not None else None
        if chat is None:
            return False
        return getattr(chat, "type", None) == "private"

    def _log_blocked_throttled(self, reason: str) -> None:
        now = time.monotonic()
        while self._auth_log_times and (now - self._auth_log_times[0]) > 60.0:
            self._auth_log_times.popleft()
        if len(self._auth_log_times) < self.MAX_AUTH_LOGS_PER_MIN:
            self._auth_log_times.append(now)
            self.ctx.log.add("AUTH", "BOT", reason)

    async def __call__(
        self,
        handler: Callable[[TelegramObject, dict[str, Any]], Awaitable[Any]],
        event: TelegramObject,
        data: dict[str, Any],
    ) -> Any:
        user = getattr(event, "from_user", None)
        uid = user.id if user is not None else None
        if uid != self.ctx.cfg.admin_id:
            self.ctx.log.inc_blocked()
            self._log_blocked_throttled(f"Отклонён доступ от ID: {uid}")
            return None
        if not self._is_private_chat(event):
            self.ctx.log.inc_blocked()
            self._log_blocked_throttled("Отклонён запрос из не-приватного чата")
            return None

        now = time.monotonic()
        while self._action_times and (now - self._action_times[0]) > self.WINDOW_SEC:
            self._action_times.popleft()
        if len(self._action_times) >= self.MAX_ACTIONS_PER_WINDOW:
            self._log_blocked_throttled("Сработал лимит частоты команд (anti-spam)")
            if isinstance(event, CallbackQuery):
                try:
                    await event.answer("⏳ Слишком часто — подожди пару секунд.")
                except Exception:
                    pass
            elif isinstance(event, Message):
                try:
                    await event.answer("⏳ Слишком часто — подожди пару секунд.")
                except Exception:
                    pass
            return None
        self._action_times.append(now)
        return await handler(event, data)


async def safe_edit(callback: CallbackQuery, text: str, reply_markup: InlineKeyboardMarkup | None = None) -> None:
    msg = callback.message
    if msg is None:
        return
    try:
        if msg.photo:
            await msg.answer(text, reply_markup=reply_markup)
        else:
            await msg.edit_text(text, reply_markup=reply_markup)
    except TelegramBadRequest as exc:
        err = str(exc).lower()
        if "message is not modified" in err:
            return
        await msg.answer(text, reply_markup=reply_markup)


# ---------------------------------------------------------------------------
# Keyboards
# ---------------------------------------------------------------------------
def kb_main(cfg: AppConfig | None = None) -> InlineKeyboardMarkup:
    rows = [
        [
            InlineKeyboardButton(text="🖥 Скриншот", callback_data="menu:screen"),
            InlineKeyboardButton(text="📊 Статус ПК", callback_data="act:status"),
        ],
        [
            InlineKeyboardButton(text="🌐 Интернет / Сеть", callback_data="menu:net"),
            InlineKeyboardButton(text="🪟 Окна и процессы", callback_data="menu:win"),
        ],
        [
            InlineKeyboardButton(text="💬 Сообщение", callback_data="menu:msg"),
            InlineKeyboardButton(text="🔊 Озвучить (TTS)", callback_data="ask:tts"),
        ],
        [
            InlineKeyboardButton(text="🎵 Медиа и звук", callback_data="menu:media"),
            InlineKeyboardButton(text="🚀 Программы", callback_data="menu:apps"),
        ],
        [
            InlineKeyboardButton(text="⏱ Таймер выкл.", callback_data="menu:timer"),
            InlineKeyboardButton(text="🔔 Мониторинг", callback_data="menu:alerts"),
        ],
        [
            InlineKeyboardButton(text="🚶 Отошёл (пауза + мут + блок)", callback_data="act:away"),
        ],
        [
            InlineKeyboardButton(text="🔒 Блокировка", callback_data="act:lock"),
            InlineKeyboardButton(text="💤 Сон", callback_data="cfm:sleep"),
        ],
        [
            InlineKeyboardButton(text="🔄 Перезагрузка", callback_data="cfm:reboot"),
            InlineKeyboardButton(text="⏻ Выключение", callback_data="cfm:shutdown"),
        ],
    ]
    if cfg is not None and cfg.experimental.extra_power_buttons:
        rows.append(
            [
                InlineKeyboardButton(text="🧊 Гибернация", callback_data="do:hibernate"),
                InlineKeyboardButton(text="⏹ Отмена таймера", callback_data="tmr:0"),
            ]
        )
    rows.append(
        [
            InlineKeyboardButton(text="📝 Лог событий", callback_data="act:log"),
            InlineKeyboardButton(text="ℹ️ Помощь", callback_data="act:help"),
        ]
    )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def kb_back() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[[InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")]]
    )


def kb_confirm(yes_cb: str, yes_label: str, back_cb: str = "menu:main") -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text=f"✅ Да, {yes_label}", callback_data=yes_cb),
                InlineKeyboardButton(text="❌ Отмена", callback_data=back_cb),
            ]
        ]
    )


def kb_screen(monitors: list[dict[str, int]], delay_sec: int) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = [
        [InlineKeyboardButton(text="🖥 Весь экран сразу", callback_data="scr:0")]
    ]
    if len(monitors) > 2:
        mon_row: list[InlineKeyboardButton] = []
        for m in monitors[1:]:
            idx = m["index"]
            mon_row.append(
                InlineKeyboardButton(
                    text=f"Монитор {idx} ({m['width']}×{m['height']})",
                    callback_data=f"scr:{idx}",
                )
            )
            if len(mon_row) == 2:
                rows.append(mon_row)
                mon_row = []
        if mon_row:
            rows.append(mon_row)
    rows.append([InlineKeyboardButton(text=f"⏱ Через {delay_sec} сек", callback_data=f"scrd:{delay_sec}")])
    rows.append([InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def kb_net() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="⚡ Пинг и статус", callback_data="net:health"),
                InlineKeyboardButton(text="🌍 Мой IP / ISP", callback_data="net:ip"),
            ],
            [
                InlineKeyboardButton(text="🚀 Тест скорости", callback_data="net:speed"),
                InlineKeyboardButton(text="📡 Адаптеры", callback_data="net:ifaces"),
            ],
            [InlineKeyboardButton(text="🔍 Проверить сайт", callback_data="ask:check_url")],
            [InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")],
        ]
    )


def kb_msg() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="📢 Всплывающее окно (ОК)", callback_data="ask:popup")],
            [InlineKeyboardButton(text="❓ Вопрос Да / Нет", callback_data="ask:question")],
            [InlineKeyboardButton(text="🌐 Открыть ссылку в браузере", callback_data="ask:url")],
            [InlineKeyboardButton(text="🧪 Тестовый звук (Chime)", callback_data="act:chime")],
            [InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")],
        ]
    )


def kb_media(step: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="⏮", callback_data="med:prev"),
                InlineKeyboardButton(text="⏯ Плей/Пауза", callback_data="med:play"),
                InlineKeyboardButton(text="⏭", callback_data="med:next"),
                InlineKeyboardButton(text="⏹", callback_data="med:stop"),
            ],
            [
                InlineKeyboardButton(text=f"🔉 -{step}%", callback_data="med:vdown"),
                InlineKeyboardButton(text="🔇 Мут", callback_data="med:mute"),
                InlineKeyboardButton(text=f"🔊 +{step}%", callback_data="med:vup"),
            ],
            [
                InlineKeyboardButton(text="0%", callback_data="vol:0"),
                InlineKeyboardButton(text="25%", callback_data="vol:25"),
                InlineKeyboardButton(text="50%", callback_data="vol:50"),
                InlineKeyboardButton(text="75%", callback_data="vol:75"),
                InlineKeyboardButton(text="100%", callback_data="vol:100"),
            ],
            [InlineKeyboardButton(text="🔄 Обновить", callback_data="menu:media")],
            [InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")],
        ]
    )


def kb_apps(apps: dict[str, str]) -> InlineKeyboardMarkup:
    rows: list[list[InlineKeyboardButton]] = []
    items = list(apps.keys())
    pair: list[InlineKeyboardButton] = []
    for i, name in enumerate(items):
        pair.append(InlineKeyboardButton(text=name[:28], callback_data=f"app:{i}"))
        if len(pair) == 2:
            rows.append(pair)
            pair = []
    if pair:
        rows.append(pair)
    rows.append([InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


def kb_windows() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="🗂 Свернуть все окна (Win+D)", callback_data="win:minall")],
            [InlineKeyboardButton(text="❌ Закрыть активное (Alt+F4)", callback_data="cfm:altf4")],
            [InlineKeyboardButton(text="📋 Процессы (Топ по RAM)", callback_data="win:procs")],
            [InlineKeyboardButton(text="🔄 Обновить окно", callback_data="menu:win")],
            [InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")],
        ]
    )


def kb_timer() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="15 мин", callback_data="tmr:15"),
                InlineKeyboardButton(text="30 мин", callback_data="tmr:30"),
                InlineKeyboardButton(text="60 мин", callback_data="tmr:60"),
                InlineKeyboardButton(text="120 мин", callback_data="tmr:120"),
            ],
            [
                InlineKeyboardButton(text="⌨️ Своё время", callback_data="ask:timer"),
                InlineKeyboardButton(text="⏹ Отменить таймер", callback_data="tmr:0"),
            ],
            [InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")],
        ]
    )


def kb_alerts(cfg: AppConfig) -> InlineKeyboardMarkup:
    a = cfg.alerts
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=f"{'✅' if a.startup_notify else '⬜'} Уведомление о запуске",
                    callback_data="alrt:startup",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"{'✅' if a.cpu_alert_enabled else '⬜'} Алерт CPU > {a.cpu_threshold}%",
                    callback_data="alrt:cpu",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"{'✅' if a.ram_alert_enabled else '⬜'} Алерт RAM > {a.ram_threshold}%",
                    callback_data="alrt:ram",
                )
            ],
            [
                InlineKeyboardButton(
                    text=f"{'✅' if a.battery_alert_enabled else '⬜'} Алерт батареи < {a.battery_threshold}%",
                    callback_data="alrt:bat",
                )
            ],
            [InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")],
        ]
    )


def kb_status() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(text="🔄 Обновить", callback_data="act:status"),
                InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main"),
            ]
        ]
    )


def volume_text(state: dict[str, Any]) -> str:
    if state["exact"] and state["percent"] is not None:
        mute_str = " <b>(МУТ)</b>" if state["muted"] else ""
        return (
            f"<b>🎵 Медиа и звук</b>\n"
            f"Устройство: {html.escape(state['device'])}\n"
            f"Громкость: <b>{state['percent']}%</b>{mute_str}"
        )
    return "<b>🎵 Медиа и звук</b>\nИспользуй кнопки ниже для управления громкостью и плеером."


def help_text() -> str:
    return (
        f"<b>ℹ️ {APP_NAME} v{APP_VERSION}</b>\n\n"
        "Локальный пульт управления твоим Windows-ПК.\n"
        "Токен бота хранится только на твоём компьютере в <code>config.json</code>.\n\n"
        "<b>Быстрые команды:</b>\n"
        "• /start, /menu — главное меню\n"
        "• /screen — сделать скриншот\n"
        "• /status — статус ПК\n"
        "• /net — проверка интернета\n"
        "• /media — управление звуком и медиа\n"
        "• /apps — быстрый запуск программ\n"
        "• /away — режим «Отошёл» (пауза + мут + блок)\n"
        "• /timer — таймер выключения\n"
        "• /help — эта справка\n\n"
        "Добавить свои программы, открыть настройки (в т.ч. <b>11 — экспериментальные</b>) или сменить токен можно в окне CMD (клавиши <b>[O]</b> и <b>[R]</b>)."
    )


# ---------------------------------------------------------------------------
# Factory: builds Bot + Dispatcher + Router
# ---------------------------------------------------------------------------
def build_bot_and_dispatcher(ctx: AppContext, preferred_tg_ip: str | None = None) -> tuple[Bot, Dispatcher]:
    if ctx.cfg.proxy_url:
        session = AiohttpSession(proxy=ctx.cfg.proxy_url)
    else:
        session = AiohttpSession()
        if preferred_tg_ip:
            session._connector_init["resolver"] = TelegramFallbackResolver(preferred_tg_ip)
    bot = Bot(
        token=ctx.cfg.bot_token,
        session=session,
        default=DefaultBotProperties(parse_mode=ParseMode.HTML),
    )
    dp = Dispatcher()
    router = Router()

    middleware = AdminOnlyMiddleware(ctx)
    router.message.middleware(middleware)
    router.callback_query.middleware(middleware)

    dp.include_router(router)

    # --- Slash Commands ---
    @router.message(CommandStart())
    @router.message(Command("menu"))
    async def cmd_start(message: Message, state: FSMContext) -> None:
        await state.clear()
        ctx.log.inc_command()
        ctx.log.add("INFO", "BOT", "Открыто главное меню")
        await message.answer(
            f"<b>🖥 {APP_NAME}</b> — {html.escape(socket.gethostname())}\nВыбери действие:",
            reply_markup=kb_main(ctx.cfg),
        )

    @router.message(Command("help"))
    async def cmd_help(message: Message) -> None:
        ctx.log.inc_command()
        await message.answer(help_text(), reply_markup=kb_back())

    @router.message(Command("screen"))
    async def cmd_screen(message: Message) -> None:
        ctx.log.inc_command()
        ctx.log.add("INFO", "BOT", "Скриншот (/screen)")
        try:
            max_w = 1280 if ctx.cfg.experimental.lite_screenshot_resize else None
            data, filename, w, h = await asyncio.to_thread(
                capture_screenshot, 0, ctx.cfg.experimental.fast_jpeg_screenshots, max_w
            )
            photo = BufferedInputFile(data, filename=filename)
            await message.answer_photo(
                photo=photo,
                caption=f"🖥 Скриншот ({w}×{h}, {format_bytes(len(data))})",
            )
        except Exception as exc:
            safe_exc = redact_secrets(str(exc), (ctx.cfg.bot_token,))
            ctx.log.add("ERR", "SYS", f"Ошибка скриншота: {safe_exc}")
            await message.answer(f"✖ Не удалось сделать скриншот: {html.escape(safe_exc)}")

    @router.message(Command("status"))
    async def cmd_status(message: Message) -> None:
        ctx.log.inc_command()
        ctx.log.add("INFO", "BOT", "Запрошен статус ПК (/status)")
        snap = await asyncio.to_thread(collect_status_snapshot, ctx.cfg.experimental.detailed_cpu_cores)
        await message.answer(format_status_html(snap), reply_markup=kb_status())

    @router.message(Command("net"))
    async def cmd_net(message: Message) -> None:
        ctx.log.inc_command()
        ctx.log.add("INFO", "NET", "Проверка интернета (/net)")
        info = await check_internet_health()
        await message.answer(format_internet_health_html(info), reply_markup=kb_net())

    @router.message(Command("media"))
    async def cmd_media(message: Message) -> None:
        ctx.log.inc_command()
        vol = await asyncio.to_thread(get_volume_state)
        await message.answer(volume_text(vol), reply_markup=kb_media(ctx.cfg.volume_step))

    @router.message(Command("apps"))
    async def cmd_apps(message: Message) -> None:
        ctx.log.inc_command()
        await message.answer("<b>🚀 Быстрый запуск программ:</b>", reply_markup=kb_apps(ctx.cfg.apps))

    @router.message(Command("timer"))
    async def cmd_timer(message: Message) -> None:
        ctx.log.inc_command()
        await message.answer(
            f"<b>⏱ Таймер выключения</b>\n{ctx.timer.status_text()}",
            reply_markup=kb_timer(),
        )

    @router.message(Command("away"))
    async def cmd_away(message: Message) -> None:
        ctx.log.inc_command()
        await asyncio.to_thread(activate_away_mode)
        ctx.log.add("OK", "SYS", "Активирован режим «Отошёл» (/away)")
        await message.answer(
            "🚶 <b>Режим «Отошёл» включён:</b>\n• медиа поставлено на паузу\n• звук заглушён (мут)\n• экран заблокирован",
            reply_markup=kb_main(ctx.cfg),
        )

    # --- Navigation ---
    @router.callback_query(F.data == "menu:main")
    async def cb_main(callback: CallbackQuery, state: FSMContext) -> None:
        await state.clear()
        await safe_edit(
            callback,
            f"<b>🖥 {APP_NAME}</b> — {html.escape(socket.gethostname())}\nВыбери действие:",
            kb_main(ctx.cfg),
        )
        await callback.answer()

    # --- Screenshots ---
    @router.callback_query(F.data == "menu:screen")
    async def cb_screen_menu(callback: CallbackQuery) -> None:
        monitors = await asyncio.to_thread(list_monitors)
        await safe_edit(
            callback,
            f"<b>🖥 Скриншот экрана</b>\nНайдено мониторов: <b>{max(1, len(monitors) - 1)}</b>",
            kb_screen(monitors, ctx.cfg.screenshot_delay_sec),
        )
        await callback.answer()

    @router.callback_query(F.data.startswith("scr:"))
    async def cb_screen_take(callback: CallbackQuery) -> None:
        if callback.message is None:
            await callback.answer("Недоступно")
            return
        mon_idx = _parse_int_arg(callback.data)
        if mon_idx is None:
            await callback.answer("Некорректные данные")
            return
        await callback.answer("Делаю скриншот...")
        ctx.log.inc_command()
        try:
            max_w = 1280 if ctx.cfg.experimental.lite_screenshot_resize else None
            data, filename, w, h = await asyncio.to_thread(
                capture_screenshot, mon_idx, ctx.cfg.experimental.fast_jpeg_screenshots, max_w
            )
            win_title = await asyncio.to_thread(get_active_window_title)
            caption = f"🖥 {'Все мониторы' if mon_idx == 0 else f'Монитор {mon_idx}'} • {w}×{h} • {format_bytes(len(data))}"
            if win_title:
                caption += f"\nАктивное окно: {win_title[:80]}"
            photo = BufferedInputFile(data, filename=filename)
            await callback.message.answer_photo(photo=photo, caption=caption)
            ctx.log.add("OK", "BOT", f"Скриншот экрана (монитор {mon_idx})")
        except Exception as exc:
            safe_exc = redact_secrets(str(exc), (ctx.cfg.bot_token,))
            ctx.log.add("ERR", "SYS", f"Ошибка скриншота: {safe_exc}")
            await callback.message.answer(f"✖ Не удалось сделать скриншот (возможно, экран заблокирован): {html.escape(safe_exc)}")

    @router.callback_query(F.data.startswith("scrd:"))
    async def cb_screen_delayed(callback: CallbackQuery) -> None:
        if callback.message is None:
            await callback.answer("Недоступно")
            return
        raw_delay = _parse_int_arg(callback.data)
        if raw_delay is None:
            await callback.answer("Некорректные данные")
            return
        delay = max(1, min(30, raw_delay))
        await callback.answer(f"Сделаю скриншот через {delay} сек...")
        ctx.log.inc_command()
        ctx.log.add("INFO", "BOT", f"Отложенный скриншот ({delay} сек)")
        await asyncio.sleep(delay)
        try:
            max_w = 1280 if ctx.cfg.experimental.lite_screenshot_resize else None
            data, filename, w, h = await asyncio.to_thread(
                capture_screenshot, 0, ctx.cfg.experimental.fast_jpeg_screenshots, max_w
            )
            photo = BufferedInputFile(data, filename=filename)
            await callback.message.answer_photo(
                photo=photo,
                caption=f"⏱ Скриншот через {delay} сек • {w}×{h} • {format_bytes(len(data))}",
            )
        except Exception as exc:
            safe_exc = redact_secrets(str(exc), (ctx.cfg.bot_token,))
            ctx.log.add("ERR", "SYS", f"Ошибка отложенного скриншота: {safe_exc}")
            await callback.message.answer(f"✖ Не удалось сделать скриншот: {html.escape(safe_exc)}")

    # --- Status ---
    @router.callback_query(F.data == "act:status")
    async def cb_status(callback: CallbackQuery) -> None:
        await callback.answer("Собираю данные...")
        ctx.log.inc_command()
        ctx.log.add("INFO", "SYS", "Запрошен статус ПК")
        snap = await asyncio.to_thread(collect_status_snapshot, ctx.cfg.experimental.detailed_cpu_cores)
        await safe_edit(callback, format_status_html(snap), kb_status())

    # --- Network / Internet Checks ---
    @router.callback_query(F.data == "menu:net")
    async def cb_net_menu(callback: CallbackQuery) -> None:
        await safe_edit(
            callback,
            "<b>🌐 Интернет и сеть</b>\nВыбери тип проверки:",
            kb_net(),
        )
        await callback.answer()

    @router.callback_query(F.data == "net:health")
    async def cb_net_health(callback: CallbackQuery) -> None:
        await callback.answer("Проверяю связь...")
        ctx.log.inc_command()
        ctx.log.add("INFO", "NET", "Проверка пинга и доступности")
        info = await check_internet_health()
        await safe_edit(callback, format_internet_health_html(info), kb_net())

    @router.callback_query(F.data == "net:ip")
    async def cb_net_ip(callback: CallbackQuery) -> None:
        await callback.answer("Запрашиваю внешний IP...")
        ctx.log.inc_command()
        ctx.log.add("INFO", "NET", "Проверка внешнего IP")
        ip_info = await get_public_ip_info()
        if ip_info["ok"]:
            text = (
                "<b>🌍 Внешний IP и провайдер</b>\n"
                f"IP: <code>{html.escape(str(ip_info['ip']))}</code>\n"
                f"Страна / город: {html.escape(str(ip_info['country']))}, {html.escape(str(ip_info['city']))}\n"
                f"Провайдер: {html.escape(str(ip_info['org']))}\n"
                f"Источник: <i>{html.escape(str(ip_info['source']))}</i>"
            )
        else:
            text = f"<b>🌍 Ошибка получения IP:</b> {html.escape(str(ip_info.get('error', '?')))}"
        await safe_edit(callback, text, kb_net())

    @router.callback_query(F.data == "net:speed")
    async def cb_net_speed(callback: CallbackQuery) -> None:
        await callback.answer("Замеряю скорость (5 МБ)...")
        await safe_edit(callback, "⏳ Замеряю скорость загрузки (5 МБ с Cloudflare)...", None)
        ctx.log.inc_command()
        ctx.log.add("INFO", "NET", "Тест скорости загрузки")
        res = await run_download_speed_test()
        if res["ok"]:
            text = (
                "<b>🚀 Тест скорости загрузки</b>\n"
                f"Скорость: <b>{res['mbps']} Мбит/с</b> ({res['mbs']} МБ/с)\n"
                f"Скачано: {format_bytes(res['bytes'])} за {res['elapsed']} сек"
            )
            ctx.log.add("OK", "NET", f"Скорость: {res['mbps']} Мбит/с")
        else:
            text = f"<b>🚀 Ошибка теста скорости:</b> {html.escape(str(res['error']))}"
            ctx.log.add("ERR", "NET", f"Ошибка speedtest: {res['error']}")
        await safe_edit(callback, text, kb_net())

    @router.callback_query(F.data == "net:ifaces")
    async def cb_net_ifaces(callback: CallbackQuery) -> None:
        ctx.log.inc_command()
        text = await asyncio.to_thread(get_network_interfaces_html)
        await safe_edit(callback, text, kb_net())
        await callback.answer()

    @router.callback_query(F.data == "ask:check_url")
    async def cb_ask_check_url(callback: CallbackQuery, state: FSMContext) -> None:
        await state.set_state(InputState.waiting_check_url)
        if callback.message is not None:
            await callback.message.answer("Отправь домен или ссылку для проверки (например, <code>github.com</code>):")
        await callback.answer()

    @router.message(InputState.waiting_check_url)
    async def handle_check_url(message: Message, state: FSMContext) -> None:
        await state.clear()
        raw = (message.text or "").strip()
        ctx.log.inc_command()
        ctx.log.add("INFO", "NET", f"Проверка сайта: {raw[:50]}")
        res = await check_url_status(raw)
        if res["ok"]:
            icon = "✅" if 200 <= res["status"] < 400 else "⚠️"
            text = (
                f"<b>{icon} Проверка сайта</b>\n"
                f"URL: <code>{html.escape(res['url'])}</code>\n"
                f"Статус: <b>HTTP {res['status']} {html.escape(res['reason'])}</b>\n"
                f"Время ответа: <b>{res['ms']} мс</b>\n"
                f"Сервер: {html.escape(res['server'])}"
            )
            if res["final_url"] != res["url"]:
                text += f"\nРедирект: <code>{html.escape(res['final_url'])}</code>"
        else:
            text = f"<b>❌ Сайт недоступен</b>\n{html.escape(res.get('error', 'ошибка'))}"
        await message.answer(text, reply_markup=kb_net())

    # --- Messages / Popups / URL / TTS ---
    @router.callback_query(F.data == "menu:msg")
    async def cb_msg_menu(callback: CallbackQuery) -> None:
        await safe_edit(callback, "<b>💬 Сообщение и взаимодействие</b>", kb_msg())
        await callback.answer()

    @router.callback_query(F.data == "ask:popup")
    async def cb_ask_popup(callback: CallbackQuery, state: FSMContext) -> None:
        await state.set_state(InputState.waiting_popup_text)
        if callback.message is not None:
            await callback.message.answer("Напиши текст для всплывающего окна на экране ПК:")
        await callback.answer()

    @router.message(InputState.waiting_popup_text)
    async def handle_popup_text(message: Message, state: FSMContext) -> None:
        await state.clear()
        text = (message.text or "").strip()[:1000]
        if not text:
            await message.answer("Пустой текст — отмена.", reply_markup=kb_msg())
            return
        ctx.log.inc_command()
        ctx.log.add("OK", "BOT", f"Показано окно: {text[:40]}")
        chat_id = message.chat.id

        async def _show_and_notify() -> None:
            await asyncio.to_thread(show_popup_ok, text)
            try:
                await bot.send_message(chat_id, f"✅ Окно с текстом закрыто (нажато ОК): <i>{html.escape(text[:100])}</i>")
            except Exception:
                pass

        asyncio.create_task(_show_and_notify())
        await message.answer(f"📢 Показал на экране ПК:\n<i>{html.escape(text)}</i>", reply_markup=kb_msg())

    @router.callback_query(F.data == "ask:question")
    async def cb_ask_question(callback: CallbackQuery, state: FSMContext) -> None:
        await state.set_state(InputState.waiting_question_text)
        if callback.message is not None:
            await callback.message.answer("Напиши вопрос с кнопками «Да / Нет», который показать на ПК:")
        await callback.answer()

    @router.message(InputState.waiting_question_text)
    async def handle_question_text(message: Message, state: FSMContext) -> None:
        await state.clear()
        text = (message.text or "").strip()[:1000]
        if not text:
            await message.answer("Пустой текст — отмена.", reply_markup=kb_msg())
            return
        ctx.log.inc_command()
        ctx.log.add("INFO", "BOT", f"Вопрос Да/Нет: {text[:40]}")
        chat_id = message.chat.id

        async def _ask_and_reply() -> None:
            yes = await asyncio.to_thread(show_popup_yes_no, text)
            answer_str = "✅ ДА" if yes else "❌ НЕТ"
            ctx.log.add("OK", "SYS", f"Ответ на вопрос: {answer_str}")
            try:
                await bot.send_message(
                    chat_id,
                    f"❓ Вопрос: <i>{html.escape(text[:120])}</i>\nОтвет на ПК: <b>{answer_str}</b>",
                )
            except Exception:
                pass

        asyncio.create_task(_ask_and_reply())
        await message.answer("❓ Вопрос показан на ПК. Жду ответа...", reply_markup=kb_msg())

    @router.callback_query(F.data == "ask:url")
    async def cb_ask_url(callback: CallbackQuery, state: FSMContext) -> None:
        await state.set_state(InputState.waiting_open_url)
        if callback.message is not None:
            await callback.message.answer("Отправь ссылку (http/https), которую открыть в браузере на ПК:")
        await callback.answer()

    @router.message(InputState.waiting_open_url)
    async def handle_open_url(message: Message, state: FSMContext) -> None:
        await state.clear()
        raw = (message.text or "").strip()
        ok, res = await asyncio.to_thread(open_web_url, raw)
        ctx.log.inc_command()
        if ok:
            ctx.log.add("OK", "BOT", f"Открыта ссылка: {res[:50]}")
            await message.answer(f"🌐 Открыл в браузере:\n<code>{html.escape(res)}</code>", reply_markup=kb_msg())
        else:
            await message.answer(f"✖ {html.escape(res)}", reply_markup=kb_msg())

    @router.callback_query(F.data == "act:chime")
    async def cb_chime(callback: CallbackQuery) -> None:
        await asyncio.to_thread(play_test_chime)
        ctx.log.inc_command()
        ctx.log.add("OK", "SYS", "Воспроизведён тестовый звук")
        await callback.answer("🔔 Звук воспроизведён")

    @router.callback_query(F.data == "ask:tts")
    async def cb_ask_tts(callback: CallbackQuery, state: FSMContext) -> None:
        await state.set_state(InputState.waiting_tts_text)
        voices = await asyncio.to_thread(list_tts_voices)
        hint = f"\nГолосов в системе: {len(voices)}" if voices else ""
        if callback.message is not None:
            await callback.message.answer(f"Напиши текст, который озвучить через колонки ПК:{hint}")
        await callback.answer()

    @router.message(InputState.waiting_tts_text)
    async def handle_tts_text(message: Message, state: FSMContext) -> None:
        await state.clear()
        text = (message.text or "").strip()[:500]
        if not text:
            await message.answer("Пустой текст — отмена.", reply_markup=kb_main(ctx.cfg))
            return
        ctx.log.inc_command()
        ctx.log.add("INFO", "SYS", f"TTS: {text[:40]}")
        chat_id = message.chat.id

        async def _speak() -> None:
            ok, err = await asyncio.to_thread(
                tts_worker.speak_sync,
                text,
                ctx.cfg.tts_rate,
                ctx.cfg.tts_volume,
            )
            if not ok:
                safe_err = redact_secrets(err, (ctx.cfg.bot_token,))
                ctx.log.add("ERR", "SYS", f"Ошибка TTS: {safe_err}")
                try:
                    await bot.send_message(chat_id, f"✖ Ошибка озвучки: {html.escape(safe_err)}")
                except Exception:
                    pass

        asyncio.create_task(_speak())
        await message.answer(f"🔊 Озвучиваю: <i>{html.escape(text)}</i>", reply_markup=kb_main(ctx.cfg))

    # --- Media & Volume ---
    @router.callback_query(F.data == "menu:media")
    async def cb_media_menu(callback: CallbackQuery) -> None:
        vol = await asyncio.to_thread(get_volume_state)
        await safe_edit(callback, volume_text(vol), kb_media(ctx.cfg.volume_step))
        await callback.answer()

    @router.callback_query(F.data.startswith("med:"))
    async def cb_media_action(callback: CallbackQuery) -> None:
        act = callback.data.split(":", 1)[1]
        ctx.log.inc_command()
        step = ctx.cfg.volume_step
        if act in {"prev", "play", "next", "stop"}:
            await asyncio.to_thread(media_key, act)
            await callback.answer("Готово")
            return
        if act == "vup":
            vol = await asyncio.to_thread(adjust_volume, step)
        elif act == "vdown":
            vol = await asyncio.to_thread(adjust_volume, -step)
        elif act == "mute":
            vol = await asyncio.to_thread(toggle_mute)
        else:
            await callback.answer("Неизвестно")
            return
        await safe_edit(callback, volume_text(vol), kb_media(step))
        await callback.answer(f"Громкость: {vol['percent']}%" if vol["percent"] is not None else "Готово")

    @router.callback_query(F.data.startswith("vol:"))
    async def cb_volume_preset(callback: CallbackQuery) -> None:
        target = _parse_int_arg(callback.data)
        if target is None or not (0 <= target <= 100):
            await callback.answer("Некорректное значение")
            return
        ctx.log.inc_command()
        vol = await asyncio.to_thread(set_volume_percent, target)
        ctx.log.add("OK", "SYS", f"Громкость установлена на {target}%")
        await safe_edit(callback, volume_text(vol), kb_media(ctx.cfg.volume_step))
        await callback.answer(f"Громкость: {target}%")

    # --- Quick Launch Apps ---
    @router.callback_query(F.data == "menu:apps")
    async def cb_apps_menu(callback: CallbackQuery) -> None:
        if ctx.cfg.apps:
            text = "<b>🚀 Быстрый запуск программ</b>\nСписок редактируется в настройках CMD (<b>[O] → 10</b>)."
        else:
            text = "<b>🚀 Быстрый запуск программ</b>\nСписок пуст. Добавь программы в CMD (<b>[O] → 10</b>)."
        await safe_edit(callback, text, kb_apps(ctx.cfg.apps))
        await callback.answer()

    @router.callback_query(F.data.startswith("app:"))
    async def cb_launch_app(callback: CallbackQuery) -> None:
        idx = _parse_int_arg(callback.data)
        if idx is None:
            await callback.answer("Некорректный индекс")
            return
        items = list(ctx.cfg.apps.items())
        if not (0 <= idx < len(items)):
            await callback.answer("Элемент не найден")
            return
        name, target = items[idx]
        ok, info = await asyncio.to_thread(launch_configured_target, target)
        ctx.log.inc_command()
        ctx.log.add("OK" if ok else "ERR", "SYS", f"Запуск {name}: {info}")
        await callback.answer(f"🚀 {name}" if ok else f"✖ {info}"[:180])

    # --- Windows & Process Manager ---
    @router.callback_query(F.data == "menu:win")
    async def cb_win_menu(callback: CallbackQuery) -> None:
        title = await asyncio.to_thread(get_active_window_title)
        await safe_edit(
            callback,
            f"<b>🪟 Окна и процессы</b>\nАктивное окно: <i>{html.escape(title[:150])}</i>",
            kb_windows(),
        )
        await callback.answer()

    @router.callback_query(F.data == "win:minall")
    async def cb_min_all(callback: CallbackQuery) -> None:
        await asyncio.to_thread(minimize_all_windows)
        ctx.log.inc_command()
        ctx.log.add("OK", "SYS", "Свёрнуты все окна (Win+D)")
        await callback.answer("🗂 Все окна свёрнуты")

    @router.callback_query(F.data == "cfm:altf4")
    async def cb_cfm_altf4(callback: CallbackQuery) -> None:
        if not ctx.cfg.experimental.confirm_window_actions:
            await asyncio.to_thread(close_active_window)
            ctx.log.inc_command()
            ctx.log.add("WARN", "SYS", "Отправлен Alt+F4 активному окну")
            await safe_edit(callback, "❌ Отправлено Alt+F4 активному окну.", kb_windows())
            await callback.answer()
            return
        title = await asyncio.to_thread(get_active_window_title)
        await safe_edit(
            callback,
            f"Закрыть активное окно (Alt+F4)?\n<i>{html.escape(title[:120])}</i>",
            kb_confirm("do:altf4", "закрыть", "menu:win"),
        )
        await callback.answer()

    @router.callback_query(F.data == "do:altf4")
    async def cb_do_altf4(callback: CallbackQuery) -> None:
        await asyncio.to_thread(close_active_window)
        ctx.log.inc_command()
        ctx.log.add("WARN", "SYS", "Отправлен Alt+F4 активному окну")
        await safe_edit(callback, "❌ Отправлено Alt+F4 активному окну.", kb_windows())
        await callback.answer()

    @router.callback_query(F.data == "win:procs")
    async def cb_procs(callback: CallbackQuery) -> None:
        procs = await asyncio.to_thread(get_top_processes, 8)
        lines = ["<b>📋 Топ-8 процессов по RAM</b>\n"]
        rows: list[list[InlineKeyboardButton]] = []
        for p in procs:
            tag = "🔒" if p["protected"] else "⚙️"
            lines.append(f"{tag} <code>{html.escape(p['name'])}</code> — {p['ram_mb']:.0f} МБ (PID {p['pid']})")
            if not p["protected"]:
                rows.append(
                    [InlineKeyboardButton(text=f"✖ Завершить {p['name'][:20]} ({p['pid']})", callback_data=f"killc:{p['pid']}")]
                )
        rows.append([InlineKeyboardButton(text="🔄 Обновить", callback_data="win:procs")])
        rows.append([InlineKeyboardButton(text="⬅️ Назад", callback_data="menu:win")])
        await safe_edit(callback, "\n".join(lines), InlineKeyboardMarkup(inline_keyboard=rows))
        await callback.answer()

    @router.callback_query(F.data.startswith("killc:"))
    async def cb_kill_confirm(callback: CallbackQuery) -> None:
        pid = _parse_int_arg(callback.data)
        if pid is None or pid <= 4:
            await callback.answer("Некорректный PID")
            return
        await safe_edit(
            callback,
            f"Точно завершить процесс PID <code>{pid}</code>?",
            kb_confirm(f"kill:{pid}", "завершить", "win:procs"),
        )
        await callback.answer()

    @router.callback_query(F.data.startswith("kill:"))
    async def cb_kill_do(callback: CallbackQuery) -> None:
        pid = _parse_int_arg(callback.data)
        if pid is None or pid <= 4:
            await callback.answer("Некорректный PID")
            return
        ok, msg_text = await asyncio.to_thread(terminate_user_process, pid)
        ctx.log.inc_command()
        ctx.log.add("WARN" if ok else "ERR", "SYS", msg_text)
        await safe_edit(
            callback,
            f"{'✅' if ok else '✖'} {html.escape(msg_text)}",
            InlineKeyboardMarkup(
                inline_keyboard=[
                    [InlineKeyboardButton(text="📋 К списку процессов", callback_data="win:procs")],
                    [InlineKeyboardButton(text="⬅️ Главное меню", callback_data="menu:main")],
                ]
            ),
        )
        await callback.answer()

    # --- Shutdown Timer ---
    @router.callback_query(F.data == "menu:timer")
    async def cb_timer_menu(callback: CallbackQuery) -> None:
        await safe_edit(callback, f"<b>⏱ Таймер выключения</b>\n{ctx.timer.status_text()}", kb_timer())
        await callback.answer()

    @router.callback_query(F.data.startswith("tmr:"))
    async def cb_timer_set(callback: CallbackQuery) -> None:
        minutes = _parse_int_arg(callback.data)
        if minutes is None or not (0 <= minutes <= 1440):
            await callback.answer("Некорректное время")
            return
        ctx.log.inc_command()
        if minutes == 0:
            await asyncio.to_thread(ctx.timer.cancel)
            ctx.log.add("INFO", "SYS", "Таймер выключения отменён")
            await safe_edit(callback, "⏹ Таймер выключения отменён.", kb_timer())
        else:
            try:
                target = await asyncio.to_thread(ctx.timer.schedule, minutes)
                ctx.log.add("WARN", "SYS", f"Таймер выключения: {minutes} мин ({target.strftime('%H:%M')})")
                await safe_edit(
                    callback,
                    f"⏱ ПК выключится через <b>{minutes} мин</b> (в <b>{target.strftime('%H:%M:%S')}</b>).",
                    kb_timer(),
                )
            except Exception as exc:
                await safe_edit(callback, f"✖ Ошибка: {html.escape(str(exc))}", kb_timer())
        await callback.answer()

    @router.callback_query(F.data == "ask:timer")
    async def cb_ask_timer(callback: CallbackQuery, state: FSMContext) -> None:
        await state.set_state(InputState.waiting_timer_minutes)
        if callback.message is not None:
            await callback.message.answer("Введи количество минут до выключения (или <code>0</code> для отмены):")
        await callback.answer()

    @router.message(InputState.waiting_timer_minutes)
    async def handle_timer_minutes(message: Message, state: FSMContext) -> None:
        await state.clear()
        raw = (message.text or "").strip()
        if not raw.isdigit():
            await message.answer("Нужно целое число минут.", reply_markup=kb_timer())
            return
        minutes = int(raw)
        ctx.log.inc_command()
        if minutes == 0:
            await asyncio.to_thread(ctx.timer.cancel)
            ctx.log.add("INFO", "SYS", "Таймер выключения отменён")
            await message.answer("⏹ Таймер отменён.", reply_markup=kb_timer())
        elif minutes > 1440:
            await message.answer("Максимум 1440 минут (24 часа).", reply_markup=kb_timer())
        else:
            try:
                target = await asyncio.to_thread(ctx.timer.schedule, minutes)
                ctx.log.add("WARN", "SYS", f"Таймер выключения: {minutes} мин")
                await message.answer(
                    f"⏱ ПК выключится через <b>{minutes} мин</b> (в <b>{target.strftime('%H:%M:%S')}</b>).",
                    reply_markup=kb_timer(),
                )
            except Exception as exc:
                safe_exc = redact_secrets(str(exc), (ctx.cfg.bot_token,))
                ctx.log.add("ERR", "SYS", f"Ошибка таймера: {safe_exc}")
                await message.answer(f"✖ Не удалось задать таймер: {html.escape(safe_exc)}", reply_markup=kb_timer())

    # --- Alerts Settings ---
    @router.callback_query(F.data == "menu:alerts")
    async def cb_alerts_menu(callback: CallbackQuery) -> None:
        await safe_edit(
            callback,
            "<b>🔔 Мониторинг и уведомления</b>\nПроверка показателей раз в 30 сек (пауза между алертами 10 мин):",
            kb_alerts(ctx.cfg),
        )
        await callback.answer()

    @router.callback_query(F.data.startswith("alrt:"))
    async def cb_alerts_toggle(callback: CallbackQuery) -> None:
        key = callback.data.split(":", 1)[1]
        a = ctx.cfg.alerts
        if key == "startup":
            a.startup_notify = not a.startup_notify
        elif key == "cpu":
            a.cpu_alert_enabled = not a.cpu_alert_enabled
        elif key == "ram":
            a.ram_alert_enabled = not a.ram_alert_enabled
        elif key == "bat":
            a.battery_alert_enabled = not a.battery_alert_enabled
        save_config(ctx.cfg)
        ctx.log.add("INFO", "CFG", f"Переключён алерт: {key}")
        await safe_edit(
            callback,
            "<b>🔔 Мониторинг и уведомления</b>\nНастройка сохранена:",
            kb_alerts(ctx.cfg),
        )
        await callback.answer("Сохранено")

    # --- Power Actions ---
    @router.callback_query(F.data == "act:away")
    async def cb_away(callback: CallbackQuery) -> None:
        await asyncio.to_thread(activate_away_mode)
        ctx.log.inc_command()
        ctx.log.add("OK", "SYS", "Активирован режим «Отошёл» (пауза + мут + блок)")
        await safe_edit(
            callback,
            "🚶 <b>Режим «Отошёл» включён:</b>\n• медиа поставлено на паузу\n• звук заглушён (мут)\n• экран заблокирован",
            kb_main(ctx.cfg),
        )
        await callback.answer("🚶 Отошёл: пауза + мут + блок")

    @router.callback_query(F.data == "act:lock")
    async def cb_lock(callback: CallbackQuery) -> None:
        await asyncio.to_thread(lock_pc)
        ctx.log.inc_command()
        ctx.log.add("OK", "SYS", "Экран заблокирован (Win+L)")
        await callback.answer("🔒 Экран заблокирован")

    @router.callback_query(F.data == "cfm:sleep")
    async def cb_cfm_sleep(callback: CallbackQuery) -> None:
        await safe_edit(callback, "Перевести ПК в спящий режим?", kb_confirm("do:sleep", "сон"))
        await callback.answer()

    @router.callback_query(F.data == "do:sleep")
    async def cb_do_sleep(callback: CallbackQuery) -> None:
        ctx.log.inc_command()
        ctx.log.add("WARN", "SYS", "Переход в спящий режим")
        await safe_edit(callback, "💤 Перевожу ПК в сон...", kb_back())
        await callback.answer()
        await asyncio.sleep(0.5)
        await asyncio.to_thread(sleep_pc)

    @router.callback_query(F.data == "cfm:reboot")
    async def cb_cfm_reboot(callback: CallbackQuery) -> None:
        await safe_edit(callback, "Точно перезагрузить ПК?", kb_confirm("do:reboot", "перезагрузить"))
        await callback.answer()

    @router.callback_query(F.data == "do:reboot")
    async def cb_do_reboot(callback: CallbackQuery) -> None:
        ctx.log.inc_command()
        ctx.log.add("WARN", "SYS", "Перезагрузка ПК через 5 сек")
        await safe_edit(callback, "🔄 Перезагружаю ПК через 5 сек...", kb_back())
        await callback.answer()
        await asyncio.to_thread(reboot_pc, 5)

    @router.callback_query(F.data == "cfm:shutdown")
    async def cb_cfm_shutdown(callback: CallbackQuery) -> None:
        await safe_edit(
            callback,
            "Точно выключить ПК?",
            InlineKeyboardMarkup(
                inline_keyboard=[
                    [
                        InlineKeyboardButton(text="✅ Да, выключить", callback_data="do:shutdown"),
                        InlineKeyboardButton(text="🧊 Гибернация", callback_data="do:hibernate"),
                    ],
                    [InlineKeyboardButton(text="❌ Отмена", callback_data="menu:main")],
                ]
            ),
        )
        await callback.answer()

    @router.callback_query(F.data == "do:shutdown")
    async def cb_do_shutdown(callback: CallbackQuery) -> None:
        ctx.log.inc_command()
        ctx.log.add("WARN", "SYS", "Выключение ПК через 5 сек")
        await safe_edit(callback, "⏻ Выключаю ПК через 5 сек...", kb_back())
        await callback.answer()
        await asyncio.to_thread(shutdown_pc, 5)

    @router.callback_query(F.data == "do:hibernate")
    async def cb_do_hibernate(callback: CallbackQuery) -> None:
        ctx.log.inc_command()
        ctx.log.add("WARN", "SYS", "Гибернация ПК")
        await safe_edit(callback, "🧊 Перевожу ПК в гибернацию...", kb_back())
        await callback.answer()
        await asyncio.to_thread(hibernate_pc)

    # --- Logs & Help ---
    @router.callback_query(F.data == "act:log")
    async def cb_log(callback: CallbackQuery) -> None:
        entries = ctx.log.recent(15)
        if not entries:
            text = "<b>📝 Лог событий</b>\nПока пусто."
        else:
            lines = ["<b>📝 Последние события:</b>\n"]
            for e in entries:
                lines.append(f"<code>{e.timestamp}</code> [{e.level}] {html.escape(e.message)}")
            text = "\n".join(lines)
        await safe_edit(callback, text, kb_back())
        await callback.answer()

    @router.callback_query(F.data == "act:help")
    async def cb_help(callback: CallbackQuery) -> None:
        await safe_edit(callback, help_text(), kb_back())
        await callback.answer()

    @router.errors()
    async def on_error(event) -> bool:
        safe_err = redact_secrets(str(event.exception), (ctx.cfg.bot_token,))
        ctx.log.add("ERR", "BOT", f"Ошибка обработчика: {safe_err}")
        return True

    return bot, dp


async def register_bot_commands(bot: Bot) -> None:
    commands = [
        BotCommand(command="start", description="Главное меню"),
        BotCommand(command="screen", description="Скриншот экрана"),
        BotCommand(command="status", description="Статус ПК"),
        BotCommand(command="net", description="Проверка интернета"),
        BotCommand(command="media", description="Медиа и громкость"),
        BotCommand(command="apps", description="Быстрый запуск программ"),
        BotCommand(command="away", description="Отошёл (пауза + мут + блок)"),
        BotCommand(command="timer", description="Таймер выключения"),
        BotCommand(command="help", description="Справка"),
    ]
    await bot.set_my_commands(commands, scope=BotCommandScopeAllPrivateChats())


async def monitor_loop(bot: Bot, ctx: AppContext, stop_event: asyncio.Event) -> None:
    """Periodic threshold monitor for CPU, RAM, and Battery alerts."""
    import psutil

    cooldown_sec = 600
    last_sent: dict[str, float] = {}
    cpu_high_streak = 0

    while not stop_event.is_set():
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=30.0)
            return
        except asyncio.TimeoutError:
            pass

        a = ctx.cfg.alerts
        now = asyncio.get_running_loop().time()

        try:
            if a.cpu_alert_enabled:
                cpu = psutil.cpu_percent(interval=0.5)
                if cpu >= a.cpu_threshold:
                    cpu_high_streak += 1
                    if cpu_high_streak >= 2 and (now - last_sent.get("cpu", 0)) > cooldown_sec:
                        last_sent["cpu"] = now
                        ctx.log.add("WARN", "SYS", f"Высокий CPU: {cpu:.0f}%")
                        await bot.send_message(
                            ctx.cfg.admin_id,
                            f"⚠️ <b>Высокая нагрузка CPU:</b> {cpu:.1f}% (порог {a.cpu_threshold}%)",
                        )
                else:
                    cpu_high_streak = 0

            if a.ram_alert_enabled:
                ram = psutil.virtual_memory().percent
                if ram >= a.ram_threshold and (now - last_sent.get("ram", 0)) > cooldown_sec:
                    last_sent["ram"] = now
                    ctx.log.add("WARN", "SYS", f"Высокий RAM: {ram:.0f}%")
                    await bot.send_message(
                        ctx.cfg.admin_id,
                        f"⚠️ <b>Мало свободной RAM:</b> занято {ram:.1f}% (порог {a.ram_threshold}%)",
                    )

            if a.battery_alert_enabled:
                bat = psutil.sensors_battery()
                if bat is not None and not bat.power_plugged and bat.percent <= a.battery_threshold:
                    if (now - last_sent.get("bat", 0)) > cooldown_sec:
                        last_sent["bat"] = now
                        ctx.log.add("WARN", "SYS", f"Низкий заряд батареи: {bat.percent:.0f}%")
                        await bot.send_message(
                            ctx.cfg.admin_id,
                            f"🔋 <b>Низкий заряд батареи:</b> {round(bat.percent)}% (не подключён к сети)",
                        )
        except Exception:
            continue
