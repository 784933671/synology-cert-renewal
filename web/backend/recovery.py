"""独立的邮箱密码找回流程，不签发登录会话。"""
import hmac
import math
import re
import secrets

from .mfa import (CHALLENGE_SECONDS, CODE_SECONDS, MAX_CODE_ATTEMPTS,
                  RESEND_SECONDS, EmailDelivery, MfaError, digest)

GRANT_SECONDS = 120


def expired():
    return MfaError(410, "reset_expired", "找回密码验证已失效，请重新输入管理员账号")


class ResetMixin:
    def _reset_schema(self, connection):
        connection.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, ip_hash TEXT NOT NULL,
                auth_version INTEGER NOT NULL, password_snapshot TEXT NOT NULL, policy_version TEXT NOT NULL,
                created REAL NOT NULL, expires REAL NOT NULL, state TEXT NOT NULL,
                code_mac TEXT NOT NULL, code_expires REAL NOT NULL, generation TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0)
        """)

    def _reset_identity(self, connection, username):
        user = connection.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        try:
            policy = self._email_policy(connection, username)
        except MfaError:
            policy = None
        if not user or not policy or not policy["verified"]:
            return None, None
        return user, policy

    def _reset_context(self, connection, token, ip, verified=False):
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            raise expired()
        row = connection.execute("SELECT * FROM password_resets WHERE token_hash=?", (digest(token),)).fetchone()
        if (not row or row["ip_hash"] != digest(ip) or not row["created"] <= self.clock() < row["expires"]
                or (row["state"] == "verified") != verified):
            raise expired()
        user, policy = self._reset_identity(connection, row["username"])
        if not row["policy_version"] and not verified:
            return row, None, None
        if (not policy or policy["policy_version"] != row["policy_version"]
                or user["auth_version"] != row["auth_version"]
                or digest(user["password_hash"]) != row["password_snapshot"]):
            raise expired()
        return row, user, policy

    def request_reset(self, ip, *, username=None, token=None):
        with self.transaction() as connection:
            now = self.clock()
            connection.execute("DELETE FROM password_resets WHERE expires<=?", (now,))
            if username is None:
                row, user, policy = self._reset_context(connection, token, ip)
                username, expires = row["username"], row["expires"]
            else:
                user, policy = self._reset_identity(connection, username)
                token, expires = secrets.token_urlsafe(32), now + CHALLENGE_SECONDS
            # 不可找回的账号也占用相同额度并走相同的倒计时和错误次数逻辑。
            self._reserve_email(connection, username, ip, now, prefix="reset:")
            code, generation = f"{secrets.randbelow(1000000):06d}", secrets.token_hex(16)
            version = policy["policy_version"] if policy else ""
            deadline = min(now + CODE_SECONDS, expires)
            connection.execute("""
                INSERT INTO password_resets(token_hash,username,ip_hash,auth_version,password_snapshot,policy_version,
                                            created,expires,state,code_mac,code_expires,generation)
                VALUES(?,?,?,?,?,?,?,?,'sending',?,?,?)
                ON CONFLICT(token_hash) DO UPDATE SET state='sending',code_mac=excluded.code_mac,
                    code_expires=excluded.code_expires,generation=excluded.generation
            """, (digest(token), username, digest(ip), user["auth_version"] if user else 0,
                  digest(user["password_hash"]) if user else "", version, now, expires,
                  self._code_mac(token, "reset:" + generation, code), deadline, generation))
            return EmailDelivery(token, code, generation, version), {
                "expires_in": math.ceil(deadline - now), "resend_after": RESEND_SECONDS}

    def finish_reset_delivery(self, delivery, success):
        with self.transaction() as connection:
            updated = connection.execute("""
                UPDATE password_resets SET state=?,code_mac=CASE WHEN ? THEN code_mac ELSE '' END
                WHERE token_hash=? AND generation=? AND state='sending'
            """, ("ready" if success else "failed", success, digest(delivery.token), delivery.generation))
            if updated.rowcount:
                self._audit(connection, "password_reset_send", success,
                            "重置密码验证码已交给邮件服务" if success else "重置密码验证码未发送")

    def verify_reset(self, token, ip, code):
        error = None
        with self.transaction() as connection:
            row, user, _ = self._reset_context(connection, token, ip)
            now = self.clock()
            if now >= row["code_expires"]:
                raise MfaError(400, "code_expired", "验证码已过期，请重新发送")
            if (not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code)
                    or not hmac.compare_digest(row["code_mac"], self._code_mac(token, "reset:" + row["generation"], code))
                    or not user or row["state"] != "ready"):
                if row["attempts"] + 1 >= MAX_CODE_ATTEMPTS:
                    connection.execute("DELETE FROM password_resets WHERE token_hash=?", (digest(token),))
                    error = MfaError(410, "reset_expired", "验证码错误次数过多，请重新申请")
                else:
                    connection.execute("UPDATE password_resets SET attempts=attempts+1 WHERE token_hash=?", (digest(token),))
                    error = MfaError(400, "invalid_code", "验证码不正确，请检查账号和邮件后重试")
            else:
                # 换用新的单次授权，原验证码和原浏览器令牌同时失效。
                grant = secrets.token_urlsafe(32)
                connection.execute("UPDATE password_resets SET token_hash=?,state='verified',code_mac='',"
                                   "generation='',created=?,expires=? WHERE token_hash=?",
                                   (digest(grant), now, now + GRANT_SECONDS, digest(token)))
            self._audit(connection, "password_reset_verify", not error,
                        "重置密码邮箱验证通过" if not error else "重置密码邮箱验证未通过")
        if error:
            raise error
        return grant

    def cancel_reset(self, token, ip):
        if re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            with self.transaction() as connection:
                connection.execute("DELETE FROM password_resets WHERE token_hash=? AND ip_hash=?", (digest(token), digest(ip)))
