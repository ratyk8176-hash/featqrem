from __future__ import annotations

import asyncio
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

from PIL import Image
from rich.console import Console

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import bot as bot_mod
import config as cfg_mod
import system_ops as sys_mod
import ui as ui_mod


class TestConfig(unittest.TestCase):
    def test_normalize_token(self) -> None:
        sample = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
        self.assertEqual(cfg_mod.normalize_token(f"  '{sample}'  "), sample)
        self.assertEqual(cfg_mod.normalize_token(f'"{sample}"'), sample)
        self.assertEqual(cfg_mod.normalize_token(f"bot{sample}"), sample)
        self.assertTrue(cfg_mod.is_valid_token_format(sample))
        self.assertFalse(cfg_mod.is_valid_token_format("bad-token"))
        self.assertFalse(cfg_mod.is_valid_token_format("123:short"))

    def test_parse_admin_id(self) -> None:
        self.assertEqual(cfg_mod.parse_admin_id("  123 456 789 "), 123456789)
        self.assertIsNone(cfg_mod.parse_admin_id("@username"))
        self.assertIsNone(cfg_mod.parse_admin_id("0"))
        self.assertIsNone(cfg_mod.parse_admin_id("-42"))
        self.assertIsNone(cfg_mod.parse_admin_id(""))

    def test_normalize_http_url(self) -> None:
        self.assertEqual(cfg_mod.normalize_http_url("github.com"), "https://github.com")
        self.assertEqual(cfg_mod.normalize_http_url("http://example.com/test"), "http://example.com/test")
        self.assertEqual(cfg_mod.normalize_http_url("http://localhost:8080/api"), "http://localhost:8080/api")
        self.assertIsNone(cfg_mod.normalize_http_url("file:///C:/Windows/win.ini"))
        self.assertIsNone(cfg_mod.normalize_http_url("javascript:alert(1)"))
        self.assertIsNone(cfg_mod.normalize_http_url("foo:bar"))
        self.assertIsNone(cfg_mod.normalize_http_url("hello world.com"))
        self.assertIsNone(cfg_mod.normalize_http_url("https://example.com:999999"))

    def test_normalize_proxy_url(self) -> None:
        self.assertEqual(cfg_mod.normalize_proxy_url("127.0.0.1:7890"), "http://127.0.0.1:7890")
        self.assertEqual(cfg_mod.normalize_proxy_url("http://127.0.0.1:7890"), "http://127.0.0.1:7890")
        self.assertEqual(cfg_mod.normalize_proxy_url(""), "")
        self.assertEqual(cfg_mod.normalize_proxy_url("ftp://127.0.0.1:21"), "")

    def test_security_redaction_and_ssrf_helpers(self) -> None:
        tok = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
        red = cfg_mod.redact_secrets(f"Error calling https://api.telegram.org/bot{tok}/getMe")
        self.assertNotIn(tok, red)
        self.assertIn("***BOT_TOKEN***", red)
        self.assertEqual(cfg_mod.redact_secrets("hello world"), "hello world")

        self.assertTrue(cfg_mod.is_private_or_local_host("localhost"))
        self.assertTrue(cfg_mod.is_private_or_local_host("127.0.0.1"))
        self.assertTrue(cfg_mod.is_private_or_local_host("192.168.1.1"))
        self.assertTrue(cfg_mod.is_private_or_local_host("10.0.0.5"))
        self.assertTrue(cfg_mod.is_private_or_local_host("169.254.169.254"))
        self.assertFalse(cfg_mod.is_private_or_local_host("example.com"))

        self.assertIsNone(cfg_mod.normalize_http_url("https://user:pass@example.com"))
        self.assertIsNone(cfg_mod.normalize_http_url("https://example.com\r\nInjected: 1"))

    def test_event_log_file_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "logs" / "featqrem.log"
            tok = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
            log = sys_mod.EventLog(log_path=log_path)
            try:
                log.add("ERR", "BOT", f"Failed token={tok}")
            finally:
                log.close()
            content = log_path.read_text(encoding="utf-8")
            self.assertNotIn(tok, content)
            self.assertIn("***BOT_TOKEN***", content)

    def test_save_load_roundtrip_and_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "config.json"
            sample_token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
            cfg = cfg_mod.AppConfig(bot_token=sample_token, admin_id=987654321, bot_username="my_pc_bot")
            cfg.experimental.fast_jpeg_screenshots = True
            cfg.experimental.lite_screenshot_resize = True
            cfg.experimental.extra_power_buttons = True
            cfg_mod.save_config(cfg, p)
            loaded = cfg_mod.load_config(p)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.bot_token, sample_token)
            self.assertEqual(loaded.admin_id, 987654321)
            self.assertTrue(loaded.is_configured())
            self.assertTrue(loaded.experimental.fast_jpeg_screenshots)
            self.assertTrue(loaded.experimental.lite_screenshot_resize)
            self.assertTrue(loaded.experimental.extra_power_buttons)
            self.assertIn("...", loaded.masked_token())

            p.write_text("{not valid json", encoding="utf-8")
            self.assertIsNone(cfg_mod.load_config(p))

    def test_config_persistence_bom_null_fields_and_sid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "config.json"
            sample_token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
            # UTF-8 with BOM + broken/null optional fields must NOT wipe token or admin_id
            payload = (
                '{"bot_token":"' + sample_token + '","admin_id":"555666777",'
                '"screenshot_delay_sec":null,"tts_rate":"bad","volume_step":true,'
                '"alerts":{"cpu_threshold":null,"ram_threshold":"x"}}'
            )
            p.write_text(payload, encoding="utf-8-sig")
            loaded = cfg_mod.load_config(p)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertTrue(loaded.is_configured())
            self.assertEqual(loaded.admin_id, 555666777)
            self.assertEqual(loaded.screenshot_delay_sec, 5)
            self.assertEqual(loaded.tts_rate, 175)
            self.assertEqual(loaded.volume_step, 10)
            self.assertEqual(loaded.alerts.cpu_threshold, 92)
            # Re-save with SID ACL and read back cleanly
            cfg_mod.save_config(loaded, p)
            reloaded = cfg_mod.load_config(p)
            self.assertIsNotNone(reloaded)
            assert reloaded is not None
            self.assertEqual(reloaded.bot_token, sample_token)
            self.assertTrue(cfg_mod._is_temp_dir(Path(tmp)))
            if os.name == "nt":
                sid = cfg_mod._get_current_user_sid()
                self.assertIsNotNone(sid)
                assert sid is not None
                self.assertTrue(sid.startswith("S-1-"))


class TestSystemOps(unittest.TestCase):
    def test_formatting(self) -> None:
        self.assertEqual(sys_mod.make_bar(50, 10), "█████░░░░░")
        self.assertEqual(sys_mod.make_bar(150, 4), "████")
        self.assertEqual(sys_mod.make_bar(-5, 4), "░░░░")
        self.assertEqual(sys_mod.format_bytes(1024), "1.0 КБ")
        self.assertIn("д", sys_mod.format_uptime(90061))

    def test_event_log(self) -> None:
        log = sys_mod.EventLog(maxlen=3)
        for i in range(5):
            log.add("INFO", "TEST", f"msg {i}")
        self.assertEqual(len(log.recent(10)), 3)
        self.assertEqual(log.recent(10)[-1].message, "msg 4")
        log.inc_command()
        log.inc_blocked()
        self.assertEqual(log.commands_handled, 1)
        self.assertEqual(log.unauthorized_blocked, 1)
        log.clear()
        self.assertEqual(log.recent(10), [])

    def test_screenshot_and_monitors(self) -> None:
        monitors = sys_mod.list_monitors()
        self.assertGreaterEqual(len(monitors), 2)
        try:
            data, filename, w, h = sys_mod.capture_screenshot(0)
            self.assertGreater(len(data), 1000)
            self.assertLessEqual(len(data), sys_mod.MAX_TG_PHOTO_BYTES)
            img = Image.open(io.BytesIO(data))
            self.assertEqual(img.size, (w, h))
            self.assertTrue(filename.endswith((".png", ".jpg")))
        except RuntimeError as exc:
            # Non-interactive/locked session denies GDI BitBlt; ensure error message is clear & user-friendly
            self.assertIn("Экран недоступен", str(exc))
            print(f"\n[DIAG] Screenshot skipped (expected in non-interactive session): {exc}")

    def test_status_snapshot_and_html_escape(self) -> None:
        snap = sys_mod.collect_status_snapshot(include_per_core=True)
        self.assertIn("cpu_total", snap)
        self.assertIn("ram_percent", snap)
        self.assertTrue(len(snap["cpu_per_core"]) >= 1)
        snap["hostname"] = "<PC>&Test"
        snap["active_window"] = "<script>alert(1)</script>"
        rendered = sys_mod.format_status_html(snap)
        self.assertIn("&lt;PC&gt;&amp;Test", rendered)
        self.assertNotIn("<script>", rendered)
        self.assertIn("По ядрам:", rendered)
        self.assertLess(rendered.index("По ядрам:"), rendered.index("<b>RAM:</b>"))

    def test_shutdown_timer_rejects_non_positive(self) -> None:
        timer = sys_mod.ShutdownTimer()
        with self.assertRaises(ValueError):
            timer.schedule(0)
        with self.assertRaises(ValueError):
            timer.schedule(-5)

    def test_process_protection(self) -> None:
        ok, _ = sys_mod.terminate_user_process(0)
        self.assertFalse(ok)
        ok, _ = sys_mod.terminate_user_process(os.getpid())
        self.assertFalse(ok)
        procs = sys_mod.get_top_processes(20)
        self.assertTrue(len(procs) > 0)
        for p in procs:
            if p["name"].lower() in sys_mod.PROTECTED_PROCESSES:
                self.assertTrue(p["protected"])
                ok, _ = sys_mod.terminate_user_process(p["pid"])
                self.assertFalse(ok)

    def test_volume_and_tts_discovery(self) -> None:
        vol = sys_mod.get_volume_state()
        self.assertTrue(vol["exact"], f"Expected exact volume via pycaw, got: {vol}")
        self.assertIsInstance(vol["percent"], int)
        self.assertIsInstance(vol["muted"], bool)
        voices = sys_mod.list_tts_voices()
        self.assertIsInstance(voices, list)
        print(f"\n[DIAG] Volume state: {vol} | TTS voices: {len(voices)}")

    def test_network_interfaces_html(self) -> None:
        html_out = sys_mod.get_network_interfaces_html()
        self.assertIn("Сетевые адаптеры", html_out)


class TestNetworkLive(unittest.IsolatedAsyncioTestCase):
    async def test_internet_health_and_ip(self) -> None:
        health = await sys_mod.check_internet_health()
        self.assertIn("online", health)
        self.assertIn("results", health)
        html_out = sys_mod.format_internet_health_html(health)
        self.assertIn("Проверка интернета", html_out)
        print(f"\n[DIAG] Internet online={health['online']} local_ip={health['local_ip']}")
        for r in health["results"]:
            print(f"       - {r['label']}: ok={r['ok']} ms={r['ms']}")

        ip_info = await sys_mod.get_public_ip_info()
        print(f"[DIAG] Public IP check: ok={ip_info['ok']} source={ip_info.get('source')} country={ip_info.get('country')}")

    async def test_url_status_checker(self) -> None:
        bad = await sys_mod.check_url_status("file:///C:/Windows/win.ini")
        self.assertFalse(bad["ok"])
        ssrf1 = await sys_mod.check_url_status("http://127.0.0.1:80")
        self.assertFalse(ssrf1["ok"])
        ssrf2 = await sys_mod.check_url_status("http://169.254.169.254/latest/meta-data/")
        self.assertFalse(ssrf2["ok"])
        ssrf3 = await sys_mod.check_url_status("http://localhost:8080")
        self.assertFalse(ssrf3["ok"])
        ssrf4 = await sys_mod.check_url_status("http://10.0.0.1/admin")
        self.assertFalse(ssrf4["ok"])
        ok_hop, _ = await sys_mod._validate_public_url("http://192.168.0.1/test")
        self.assertFalse(ok_hop)
        ok = await sys_mod.check_url_status("example.com")
        print(f"[DIAG] example.com check: ok={ok['ok']} status={ok.get('status')} ms={ok.get('ms')}")

    async def test_invalid_telegram_token_check(self) -> None:
        res = await sys_mod.verify_telegram_token("123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw", timeout_sec=8)
        self.assertFalse(res["ok"])
        print(f"[DIAG] Fake token verify: network_error={res['network_error']} error={res['error']}")


class TestBotAndUI(unittest.IsolatedAsyncioTestCase):
    async def test_callback_data_lengths_under_64_bytes(self) -> None:
        cfg = cfg_mod.AppConfig(
            bot_token="123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
            admin_id=123456,
        )
        keyboards = [
            bot_mod.kb_main(cfg),
            bot_mod.kb_back(),
            bot_mod.kb_confirm("do:shutdown", "выключить"),
            bot_mod.kb_screen(sys_mod.list_monitors(), 5),
            bot_mod.kb_net(),
            bot_mod.kb_msg(),
            bot_mod.kb_media(10),
            bot_mod.kb_apps(cfg.apps),
            bot_mod.kb_windows(),
            bot_mod.kb_timer(),
            bot_mod.kb_alerts(cfg),
            bot_mod.kb_status(),
        ]
        # Verify experimental extra_power_buttons actually adds buttons to kb_main
        cfg_extra = cfg_mod.AppConfig(
            bot_token=cfg.bot_token,
            admin_id=cfg.admin_id,
        )
        cfg_extra.experimental.extra_power_buttons = True
        self.assertGreater(
            len(bot_mod.kb_main(cfg_extra).inline_keyboard),
            len(bot_mod.kb_main(cfg).inline_keyboard),
        )
        keyboards.append(bot_mod.kb_main(cfg_extra))
        main_callbacks = [
            btn.callback_data
            for row in bot_mod.kb_main(cfg).inline_keyboard
            for btn in row
        ]
        self.assertIn("act:away", main_callbacks)
        for kb in keyboards:
            for row in kb.inline_keyboard:
                for btn in row:
                    if btn.callback_data is not None:
                        self.assertLessEqual(
                            len(btn.callback_data.encode("utf-8")),
                            64,
                            f"callback_data too long: {btn.callback_data}",
                        )

    def test_custom_icon_asset(self) -> None:
        ico_path = ROOT / "assets" / "featqrem.ico"
        self.assertTrue(ico_path.is_file())
        img = Image.open(ico_path)
        self.assertEqual(img.format, "ICO")
        self.assertGreaterEqual(len(img.info.get("sizes", set())), 4)

    async def test_admin_middleware_blocks_and_allows(self) -> None:
        cfg = cfg_mod.AppConfig(
            bot_token="123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
            admin_id=42,
        )
        log = sys_mod.EventLog()
        ctx = bot_mod.AppContext(cfg=cfg, log=log)
        mw = bot_mod.AdminOnlyMiddleware(ctx)
        handler = AsyncMock(return_value="OK")

        # Unauthorized user
        ev_bad = SimpleNamespace(from_user=SimpleNamespace(id=999), chat=SimpleNamespace(type="private"))
        res_bad = await mw(handler, ev_bad, {})
        self.assertIsNone(res_bad)
        self.assertEqual(log.unauthorized_blocked, 1)
        handler.assert_not_called()

        # Authorized user in GROUP chat must be blocked!
        ev_grp = SimpleNamespace(from_user=SimpleNamespace(id=42), chat=SimpleNamespace(type="supergroup"))
        res_grp = await mw(handler, ev_grp, {})
        self.assertIsNone(res_grp)
        self.assertEqual(log.unauthorized_blocked, 2)
        handler.assert_not_called()

        # Authorized user in PRIVATE chat allowed
        ev_ok = SimpleNamespace(from_user=SimpleNamespace(id=42), chat=SimpleNamespace(type="private"))
        res_ok = await mw(handler, ev_ok, {})
        self.assertEqual(res_ok, "OK")
        handler.assert_called_once()

        # Rate limiter blocks burst past 20 actions / 10s
        for _ in range(19):
            await mw(handler, ev_ok, {})
        res_limited = await mw(handler, ev_ok, {})
        self.assertIsNone(res_limited)

    def test_parse_int_arg(self) -> None:
        self.assertEqual(bot_mod._parse_int_arg("vol:50"), 50)
        self.assertEqual(bot_mod._parse_int_arg("tmr:0"), 0)
        self.assertIsNone(bot_mod._parse_int_arg("vol:abc"))
        self.assertIsNone(bot_mod._parse_int_arg("broken"))
        self.assertIsNone(bot_mod._parse_int_arg(None))

    async def test_bot_build_and_close(self) -> None:
        cfg = cfg_mod.AppConfig(
            bot_token="123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
            admin_id=42,
        )
        log = sys_mod.EventLog()
        ctx = bot_mod.AppContext(cfg=cfg, log=log)
        bot, dp = bot_mod.build_bot_and_dispatcher(ctx)
        try:
            self.assertIsNotNone(bot)
            self.assertIsNotNone(dp)
        finally:
            await bot.session.close()

    def test_ui_renders_with_brackets_without_markup_error(self) -> None:
        buf = io.StringIO()
        con = Console(file=buf, width=100, force_terminal=False, no_color=True)
        cfg = cfg_mod.AppConfig(
            bot_token="123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
            admin_id=42,
            bot_username="test_[bot]",
        )
        log = sys_mod.EventLog()
        log.add("ERR", "NET", "[Errno 10054] Connection reset by [peer]")
        log.add("OK", "SYS", "Loaded config [C:\\Users\\test\\config.json]")
        ui_mod.print_banner(con)
        panel = ui_mod.render_dashboard(cfg, log, ui_mod.datetime.now(), online=True, tick=1)
        con.print(panel)
        output = buf.getvalue()
        self.assertIn("featqrem", output)
        self.assertIn("Errno 10054", output)
        self.assertIn("Настройки (1-11)", output)
        self.assertIn("Эксперим.", output)
        self.assertNotIn("[S]", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
