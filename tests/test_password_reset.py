"""找回密码接口回归。使用临时数据库和内存邮件桥，不访问 NAS。"""
import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx

from web.backend.app import CHALLENGE_COOKIE, COOKIE, RESET_COOKIE, create_app
from web.backend.auth import AuthStore
from web.backend.config import Config
from web.backend.mfa import MfaError

ORIGIN = "https://ttxli.cn:18443"
IP = "10.10.10.24"
PASSWORD = "fixture-initial-password-42"
NEW = "fixture-new-password-99"
EMAIL = "owner@example.com"
VERSION = "a" * 32
RESET = "/api/login/reset/"


class ResetTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.now = 1700000000.0
        self.data = Path(temp.name) / "data"
        self.store = AuthStore(self.data, clock=lambda: self.now)
        self.store.initialize("admin", PASSWORD)
        self.store.configure_email_login("admin", EMAIL, VERSION)
        with self.store.transaction() as connection:
            connection.execute("UPDATE login_security SET verified=1")
        self.bridge = AsyncMock()
        self.bridge.call.return_value = {"accepted": True}
        self.app = create_app(Config(data_dir=self.data, allowed_networks=("10.10.10.0/24",),
                                     allowed_hosts=("ttxli.cn:18443",), origin=ORIGIN), self.store, self.bridge)
        self.client = self.client_for()

    def client_for(self, ip=IP):
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app, client=(ip, 43210)),
                                   headers={"Origin": ORIGIN}, base_url=ORIGIN)
        self.addAsyncCleanup(client.aclose)
        return client

    async def start(self, username="admin"):
        return await self.client.post(RESET + "start", json={"username": username})

    async def verify(self, code, client=None):
        return await (client or self.client).post(RESET + "verify", json={"code": code})

    async def complete(self, password=NEW, client=None):
        return await (client or self.client).post(RESET + "complete", json={"new_password": password})

    def last_code(self):
        return self.bridge.call.call_args.args[1]["code"]

    async def grant(self):
        self.assertEqual((await self.start()).status_code, 202)
        response = await self.verify(self.last_code())
        self.assertEqual(response.json(), {"expires_in": 120})
        return self.client.cookies[RESET_COOKIE]

    async def test_full_flow_keeps_login_mfa_revokes_existing_sessions_and_pending_challenges(self):
        old = self.client_for()
        login = {"username": "admin", "password": PASSWORD}
        await old.post("/api/login", json=login)
        await old.post("/api/login/verify", json={"code": self.last_code()})
        self.assertIn(COOKIE, old.cookies)
        self.now += 61
        pending = self.client_for()
        with patch("web.backend.mfa.secrets.randbelow", return_value=111111):
            await pending.post("/api/login", json=login)
        with patch("web.backend.recovery.secrets.randbelow", return_value=222222):
            start = await self.start()
        self.bridge.call.assert_awaited_with("auth.reset.send", {"code": "222222", "policy_version": VERSION})
        for text in ("HttpOnly", "Secure", "SameSite=strict", "Path=/"):
            self.assertIn(text, start.headers["set-cookie"])
        self.assertNotIn(CHALLENGE_COOKIE, self.client.cookies)
        self.assertEqual((await self.verify("111111")).status_code, 400)
        self.assertEqual((await pending.post("/api/login/verify", json={"code": "222222"})).status_code, 400)
        original = self.client.cookies[RESET_COOKIE]
        self.assertEqual((await self.verify("222222")).status_code, 200)
        grant = self.client.cookies[RESET_COOKIE]
        self.assertNotEqual(grant, original)
        replay = self.client_for()
        replay.cookies.set(RESET_COOKIE, original)
        self.assertEqual((await self.complete(client=replay)).status_code, 410)
        self.assertEqual((await self.client.get("/api/session")).status_code, 401)
        self.assertEqual((await old.get("/api/session")).status_code, 200)
        for password in (PASSWORD, "short", None, "bad\x00password-not-allowed", "bad\npassword-not-allowed"):
            self.assertEqual((await self.complete(password)).status_code, 400)
        self.assertEqual((await self.complete()).json(), {"ok": True})
        self.assertNotIn(RESET_COOKIE, self.client.cookies)
        self.assertNotIn(COOKIE, self.client.cookies)
        self.assertEqual((await old.get("/api/session")).status_code, 401)
        self.assertEqual((await pending.post("/api/login/verify", json={"code": "111111"})).status_code, 410)
        replay.cookies.set(RESET_COOKIE, grant)
        self.assertEqual((await self.complete(client=replay)).status_code, 410)
        self.assertFalse(self.store.credentials_valid("admin", PASSWORD))
        self.now += 61
        login["password"] = NEW
        result = await self.client.post("/api/login", json=login)
        self.assertTrue(result.json()["verification_required"])
        self.assertNotIn(COOKIE, self.client.cookies)
        result = await self.client.post("/api/login/verify", json={"code": self.last_code()})
        self.assertFalse(result.json()["must_change_password"])
        with self.store.transaction() as connection:
            self.assertTrue(connection.execute("SELECT 1 FROM security_alerts WHERE event_type='security_change'").fetchone())
            audit = str([tuple(row) for row in connection.execute("SELECT action,message FROM audit")])
            for secret in ("222222", EMAIL, PASSWORD, NEW, original, grant):
                self.assertNotIn(secret, audit)

    async def test_ineligible_accounts_and_failed_mail_have_uniform_responses(self):
        for kind in ("unknown", "failure", "unverified", "disabled"):
            self.now += 61
            if kind == "unverified":
                self.store.configure_email_login("admin", EMAIL, VERSION)
            if kind == "disabled":
                self.store.configure_email_login("admin", enabled=False)
            self.bridge.call.reset_mock()
            self.bridge.call.side_effect = RuntimeError("secret")
            result = await self.start("unknown" if kind == "unknown" else "admin")
            self.assertEqual(result.status_code, 202)
            self.assertEqual(result.json(), {"expires_in": 300, "resend_after": 60})
            self.assertEqual(self.bridge.call.await_count, int(kind == "failure"))
            code = self.last_code() if kind == "failure" else "111111"
            self.assertEqual((await self.verify(code)).json()["error"]["code"], "invalid_code")
            self.assertEqual((await self.start("unknown" if kind == "unknown" else "admin")).status_code, 429)
            self.assertEqual((await self.complete()).status_code, 410)

    async def test_resend_preserves_attempts_and_lockout_does_not_block_login(self):
        with patch("web.backend.recovery.secrets.randbelow", side_effect=[111111, 222222]):
            await self.start()
            limited = await self.client.post(RESET + "resend", json={})
            self.assertEqual(limited.status_code, 429)
            self.assertEqual(limited.headers["Retry-After"], "60")
            for _ in range(3):
                self.assertEqual((await self.verify("000000")).status_code, 400)
            self.now += 60
            self.assertEqual((await self.client.post(RESET + "resend", json={})).status_code, 202)
        self.assertEqual((await self.verify("111111")).status_code, 400)
        self.assertEqual((await self.verify("００００００")).status_code, 410)
        self.assertEqual((await self.verify("222222")).status_code, 410)
        result = await self.client.post("/api/login", json={"username": "admin", "password": PASSWORD})
        self.assertTrue(result.json()["verification_required"])

    async def test_expiry_ip_cookie_and_cancel(self):
        self.assertEqual((await self.complete()).status_code, 410)
        await self.start()
        code = self.last_code()
        other = self.client_for("10.10.10.26")
        other.cookies.set(RESET_COOKIE, self.client.cookies[RESET_COOKIE])
        self.assertEqual((await self.verify(code, other)).status_code, 410)
        self.now += 300
        self.assertEqual((await self.verify(code)).json()["error"]["code"], "code_expired")
        self.now += 300
        self.assertEqual((await self.client.post(RESET + "resend", json={})).status_code, 410)
        grant = await self.grant()
        other.cookies.set(RESET_COOKIE, grant)
        self.assertEqual((await self.complete(client=other)).status_code, 410)
        self.now += 120
        self.assertEqual((await self.complete()).status_code, 410)
        grant = await self.grant()
        await self.client.post(RESET + "cancel", json={})
        with self.assertRaises(MfaError):
            self.store.complete_reset(grant, IP, NEW)

    async def test_terminal_password_and_policy_changes_invalidate_grant(self):
        await self.grant()
        self.store.initialize("admin", "terminal-password-456", reset=True)
        self.assertEqual((await self.complete()).status_code, 410)
        self.now += 60
        await self.grant()
        self.store.configure_email_login("admin", EMAIL, "b" * 32)
        self.assertEqual((await self.complete()).status_code, 410)
        self.assertTrue(self.store.credentials_valid("admin", "terminal-password-456"))

    async def test_concurrent_consumption_is_atomic(self):
        grant = await self.grant()
        results = await asyncio.gather(*(asyncio.to_thread(self.store.complete_reset, grant, IP, NEW)
                                         for _ in range(2)), return_exceptions=True)
        self.assertEqual(results.count(None), 1)
        self.assertEqual([error.status for error in results if isinstance(error, MfaError)], [410])

    async def test_stale_delivery_restart_and_malformed_requests(self):
        for action, body in (("start", {"username": "admin", "email": EMAIL}),
                             ("start", {"username": "x@"}), ("resend", {"username": "admin"}),
                             ("complete", {"new_password": NEW, "username": "admin"}),
                             ("verify", {"code": "123456", "token": "invalid"}), ("cancel", {"extra": 1})):
            self.assertEqual((await self.client.post(RESET + action, json=body)).status_code, 400)
        result = await self.client.post(RESET + "start", json={"username": "admin"}, headers={"Origin": "https://bad.invalid"})
        self.assertEqual(result.status_code, 403)
        self.bridge.call.assert_not_called()
        first, _ = self.store.request_reset(IP, username="admin")
        self.now += 60
        second, _ = self.store.request_reset(IP, token=first.token)
        self.store.finish_reset_delivery(first, True)
        with self.assertRaises(MfaError):
            self.store.verify_reset(second.token, IP, second.code)
        reopened = AuthStore(self.data, clock=lambda: self.now)
        with self.assertRaises(MfaError):
            reopened.request_reset(IP, username="admin")
        reopened.finish_reset_delivery(second, True)
        grant = reopened.verify_reset(second.token, IP, second.code)
        with self.assertRaises(MfaError):
            reopened.verify_reset(second.token, IP, second.code)
        with reopened.transaction() as connection:
            row = connection.execute("SELECT * FROM password_resets").fetchone()
            self.assertEqual(row["code_mac"], "")
            self.assertNotIn(grant, tuple(row))
