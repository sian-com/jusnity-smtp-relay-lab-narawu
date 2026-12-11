#!/usr/bin/env python3
"""lab_dept_mta：教材用の最小 SMTP サーバ（部局が独自に運用する送信サーバの役）。

閉じた Docker ネットワークの中だけで動かす教材です。外部ドメイン宛てのメールは
DNS を引かず、設定した中継先（同じ Compose の中の sink）へだけ渡します。
実在する MTA 製品の再現ではありません。
"""
import asyncio
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import os
import re
import smtplib
import threading
import time
import tomllib
import urllib.request
import uuid
from collections import deque
from email.utils import formatdate

CONFIG_PATH = os.environ.get("MTA_CONFIG", "/app/mta.toml")
USERS_PATH = os.environ.get("MTA_USERS", "/app/users.toml")
DATA_DIR = os.environ.get("MTA_DATA_DIR", "/data")
SERVICE_ID = "jusnity-smtp-relay-lab"

with open(CONFIG_PATH, "rb") as _f:
    CFG = tomllib.load(_f)
with open(USERS_PATH, "rb") as _f:
    USERS = tomllib.load(_f).get("users", {})

SERVER = CFG["server"]
RELAY = CFG["relay"]
AUTH = CFG["auth"]
CENTRAL = CFG.get("central_log", {})
RATE = CFG.get("rate_limit", {})

SERVER_ID = SERVER["server_id"]
HOSTNAME = SERVER["hostname"]
VARIANT = SERVER["variant"]
LISTEN_HOST = os.environ.get("MTA_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("MTA_LISTEN_PORT", SERVER.get("listen_port", 2525)))
LOCAL_DOMAINS = {d.lower() for d in SERVER["local_domains"]}
MAX_BYTES = int(SERVER.get("max_message_bytes", 262144))
MAX_RCPTS = int(SERVER.get("max_recipients_per_message", 50))
RELAY_NETWORKS = [ipaddress.ip_network(n, strict=False) for n in RELAY.get("relay_networks", [])]
SMARTHOST = os.environ.get("MTA_SMARTHOST", RELAY["smarthost"])
SMARTHOST_PORT = int(os.environ.get("MTA_SMARTHOST_PORT", RELAY.get("smarthost_port", 2526)))

RATE_WINDOW = int(RATE.get("window_seconds", 600))
RATE_MAX = int(RATE.get("max_external_recipients", 10))

# 利用者の住所録（小文字のメールアドレス → 利用者名）
ADDRESS_BOOK = {u["address"].lower(): name for name, u in USERS.items()}

ADDR_RE = re.compile(r"^[A-Za-z0-9._+\-]{1,64}@[A-Za-z0-9.\-]{1,190}$")
MAIL_RE = re.compile(r"^FROM:\s*<([^<>]*)>(?:\s+.*)?$", re.I)
RCPT_RE = re.compile(r"^TO:\s*<([^<>]+)>(?:\s+.*)?$", re.I)
LINE_LIMIT = 1000
IDLE_TIMEOUT = 120
MAX_AUTH_FAILURES = 3
# 照合用のダミー（どのパスワードとも一致しない。反復回数は users.toml と同じ）
DUMMY_HASH = "pbkdf2_sha256$120000$" + "00" * 16 + "$" + "00" * 32

_file_lock = threading.Lock()


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def append_jsonl(name: str, obj: dict) -> None:
    path = os.path.join(DATA_DIR, name)
    with _file_lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def post_central(event: dict) -> None:
    """中央の監視サーバへ送信ログを1件送る（url が空なら何もしない）。"""
    url = (CENTRAL.get("url") or "").strip()
    if not url:
        return
    body = json.dumps(event, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {CENTRAL.get('token', '')}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            r.read()
    except Exception as e:  # 監視側の不調で送信処理を止めない
        print(json.dumps({"event": "central_log_error", "error": type(e).__name__}), flush=True)


async def record(event: dict) -> None:
    """送信ログを標準出力・ローカルのファイル・（設定があれば）中央へ書く。本文や件名は入れない。"""
    event = {"ts": now_iso(), "server_id": SERVER_ID, **event}
    print(json.dumps(event, ensure_ascii=False), flush=True)
    append_jsonl("maillog.jsonl", event)
    await asyncio.to_thread(post_central, event)


def verify_password(stored: str, password: str) -> bool:
    try:
        algo, iters, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iters))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk.hex(), hash_hex)


def normalize_login(authcid: str) -> str:
    login = authcid.strip().lower()
    if "@" in login:
        local, _, domain = login.rpartition("@")
        if domain in LOCAL_DOMAINS:
            login = local
    return login


def authenticate(authcid: str, password: str) -> str | None:
    """認証に成功したら利用者名を返す。"""
    mode = AUTH.get("mode", "verify")
    login = normalize_login(authcid)
    if mode == "accept_any":
        # 動作確認用の暫定設定：利用者名もパスワードも照合しない
        return login or None
    if mode == "verify":
        user = USERS.get(login)
        # 存在しない利用者でも同じ重さのハッシュ計算をして、応答時間の差から利用者の有無を推測させない
        ok = verify_password(user["password_hash"] if user else DUMMY_HASH, password)
        return login if (user and password and ok) else None
    return None


def split_domain(address: str) -> str:
    return address.rpartition("@")[2].lower().rstrip(".")


def client_in_relay_networks(client_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in RELAY_NETWORKS)


class ExternalRateLimiter:
    """送信者ごとに、外部ドメイン宛ての受付件数を一定時間あたりの上限までに抑える。"""

    def __init__(self, window: int, limit: int):
        self.window = window
        self.limit = limit
        self.hits: dict[str, deque] = {}
        self.alerted_at: dict[str, float] = {}
        self.lock = threading.Lock()

    def try_consume(self, key: str) -> tuple[bool, int, bool]:
        """(受け付けてよいか, 窓の中の件数, 今回警報を出すべきか) を返す。"""
        now = time.monotonic()
        with self.lock:
            dq = self.hits.setdefault(key, deque())
            while dq and now - dq[0] >= self.window:
                dq.popleft()
            if len(dq) < self.limit:
                dq.append(now)
                return True, len(dq), False
            last = self.alerted_at.get(key)
            should_alert = last is None or now - last >= self.window
            if should_alert:
                self.alerted_at[key] = now
            return False, len(dq), should_alert


RATE_LIMITER = ExternalRateLimiter(RATE_WINDOW, RATE_MAX)


def sender_matches_login(auth_user: str, sender: str) -> bool:
    """認証した利用者が名乗ってよい差出人は本人のアドレスだけ。"""
    user = USERS.get(auth_user)
    return bool(user) and sender.lower() == user["address"].lower()


def deliver_local(queue_id: str, mail_from: str, rcpts: list[str], raw: bytes) -> None:
    os.makedirs(os.path.join(DATA_DIR, "mailbox"), exist_ok=True)
    for rcpt in rcpts:
        name = ADDRESS_BOOK[rcpt.lower()]
        append_jsonl(
            os.path.join("mailbox", f"{name}.jsonl"),
            {"queue_id": queue_id, "received_at": now_iso(), "mail_from": mail_from, "size": len(raw),
             "message": raw.decode("utf-8", "replace")},
        )


def deliver_external(mail_from: str, rcpts: list[str], raw: bytes) -> None:
    with smtplib.SMTP(SMARTHOST, SMARTHOST_PORT, local_hostname=HOSTNAME, timeout=10) as s:
        s.sendmail(mail_from, rcpts, raw)


class Session:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader = reader
        self.writer = writer
        peer = writer.get_extra_info("peername")
        self.client_ip = peer[0] if peer else "unknown"
        self.helo = None
        self.auth_user = None
        self.auth_failures = 0
        self.reset()

    def reset(self) -> None:
        self.mail_from = None
        self.rcpt_local: list[str] = []
        self.rcpt_external: list[str] = []

    async def reply(self, line: str) -> None:
        self.writer.write((line + "\r\n").encode("utf-8"))
        await self.writer.drain()

    async def read_line(self) -> str | None:
        raw = await asyncio.wait_for(self.reader.readline(), IDLE_TIMEOUT)
        if not raw:
            return None
        if len(raw) > LINE_LIMIT + 2:
            raise ValueError("line too long")
        return raw.decode("utf-8", "replace").rstrip("\r\n")

    def relay_allowed(self) -> bool:
        if self.auth_user:
            return True
        return client_in_relay_networks(self.client_ip)

    # --- コマンド ---
    async def cmd_ehlo(self, arg: str, extended: bool) -> None:
        self.helo = (arg or "unknown").strip()[:200]
        self.reset()
        if not extended:
            await self.reply(f"250 {HOSTNAME}")
            return
        for line in (f"250-{HOSTNAME} Hello {self.helo}", f"250-SIZE {MAX_BYTES}", "250-8BITMIME",
                     "250-AUTH PLAIN", "250 ENHANCEDSTATUSCODES"):
            await self.reply(line)

    async def cmd_auth(self, arg: str) -> bool:
        if self.auth_user:
            await self.reply("503 5.5.1 Already authenticated")
            return True
        if self.mail_from is not None:
            await self.reply("503 5.5.1 AUTH not permitted during a mail transaction")
            return True
        parts = arg.split()
        if not parts or parts[0].upper() != "PLAIN":
            await self.reply("504 5.5.4 Unrecognized authentication type")
            return True
        if len(parts) >= 2:
            resp = parts[1]
        else:
            await self.reply("334 ")
            resp = await self.read_line()
            if resp is None:
                return False
        if resp.strip() == "*":
            await self.reply("501 5.7.0 Authentication cancelled")
            return True
        try:
            pieces = base64.b64decode(resp.strip(), validate=True).decode("utf-8").split("\0")
        except (binascii.Error, ValueError):
            await self.reply("501 5.5.2 Cannot decode response")
            return True
        if len(pieces) != 3:
            await self.reply("501 5.5.2 Malformed PLAIN response")
            return True
        _authzid, authcid, password = pieces
        user = await asyncio.to_thread(authenticate, authcid, password)
        if user:
            self.auth_user = user
            await record({"event": "auth_success", "client_ip": self.client_ip, "auth_user": user})
            await self.reply("235 2.7.0 Authentication successful")
            return True
        self.auth_failures += 1
        await record({"event": "auth_failed", "client_ip": self.client_ip, "login": normalize_login(authcid)[:64]})
        await self.reply("535 5.7.8 Authentication credentials invalid")
        if self.auth_failures >= MAX_AUTH_FAILURES:
            await self.reply("421 4.7.0 Too many authentication failures")
            return False
        return True

    async def cmd_mail(self, arg: str) -> None:
        if self.helo is None:
            await self.reply("503 5.5.1 Send EHLO/HELO first")
            return
        if self.mail_from is not None:
            await self.reply("503 5.5.1 Nested MAIL command")
            return
        m = MAIL_RE.match(arg)
        if not m:
            await self.reply("501 5.5.4 Syntax: MAIL FROM:<address>")
            return
        sender = m.group(1).strip()
        if sender and not ADDR_RE.match(sender):
            await self.reply("553 5.1.7 Bad sender address syntax")
            return
        if self.auth_user and not sender_matches_login(self.auth_user, sender):
            await record({"event": "sender_rejected", "reason": "sender_login_mismatch", "client_ip": self.client_ip,
                          "auth_user": self.auth_user, "mail_from": sender[:254]})
            await self.reply("553 5.7.1 Sender address rejected: not owned by authenticated user")
            return
        self.mail_from = sender
        await self.reply("250 2.1.0 Ok")

    async def cmd_rcpt(self, arg: str) -> None:
        if self.mail_from is None:
            await self.reply("503 5.5.1 Need MAIL before RCPT")
            return
        m = RCPT_RE.match(arg)
        if not m:
            await self.reply("501 5.5.4 Syntax: RCPT TO:<address>")
            return
        rcpt = m.group(1).strip()
        if not ADDR_RE.match(rcpt) or "%" in rcpt or "!" in rcpt:
            await self.reply("553 5.1.3 Bad recipient address syntax")
            return
        if len(self.rcpt_local) + len(self.rcpt_external) >= MAX_RCPTS:
            await self.reply("452 4.5.3 Too many recipients")
            return
        domain = split_domain(rcpt)
        if domain in LOCAL_DOMAINS:
            if rcpt.lower() not in ADDRESS_BOOK:
                await self.reply("550 5.1.1 User unknown")
                return
            self.rcpt_local.append(rcpt)
            await self.reply("250 2.1.5 Ok")
            return
        # 外部ドメイン宛て＝中継
        if not self.relay_allowed():
            await record({"event": "rcpt_rejected", "reason": "relay_denied", "client_ip": self.client_ip,
                          "auth_user": self.auth_user, "mail_from": self.mail_from, "rcpt_domain": domain})
            await self.reply("554 5.7.1 Relay access denied")
            return
        key = self.auth_user or f"net:{self.client_ip}"
        allowed, count, should_alert = RATE_LIMITER.try_consume(key)
        if not allowed:
            await record({"event": "rcpt_rejected", "reason": "rate_limit_exceeded", "client_ip": self.client_ip,
                          "auth_user": self.auth_user, "mail_from": self.mail_from, "rcpt_domain": domain})
            if should_alert:
                alert = {"ts": now_iso(), "server_id": SERVER_ID, "event": "alert", "kind": "rate_limit_exceeded",
                         "auth_user": self.auth_user, "client_ip": self.client_ip, "window_seconds": RATE_WINDOW,
                         "limit": RATE_MAX, "count_in_window": count}
                append_jsonl("alerts.jsonl", alert)
                await record({k: v for k, v in alert.items() if k not in ("ts", "server_id")})
            await self.reply("451 4.7.1 Rate limit exceeded for external recipients, try again later")
            return
        self.rcpt_external.append(rcpt)
        await self.reply("250 2.1.5 Ok")

    async def cmd_data(self) -> bool:
        if self.mail_from is None:
            await self.reply("503 5.5.1 Need MAIL command")
            return True
        if not self.rcpt_local and not self.rcpt_external:
            await self.reply("554 5.5.1 No valid recipients")
            return True
        await self.reply("354 End data with <CR><LF>.<CR><LF>")
        chunks: list[bytes] = []
        size = 0
        too_big = False
        while True:
            raw = await asyncio.wait_for(self.reader.readline(), IDLE_TIMEOUT)
            if not raw:
                return False
            if raw in (b".\r\n", b".\n"):
                break
            if raw.startswith(b".."):
                raw = raw[1:]
            size += len(raw)
            if size > MAX_BYTES:
                too_big = True
                continue
            chunks.append(raw)
        if too_big:
            self.reset()
            await self.reply("552 5.3.4 Message size exceeds fixed limit")
            return True
        queue_id = uuid.uuid4().hex[:12].upper()
        auth_note = f" (authenticated as {self.auth_user})" if self.auth_user else ""
        received = (f"Received: from {self.helo} ([{self.client_ip}])\r\n"
                    f"\tby {HOSTNAME} with ESMTP id {queue_id}{auth_note};\r\n\t{formatdate(localtime=True)}\r\n")
        raw_msg = received.encode("utf-8") + b"".join(chunks)
        try:
            if self.rcpt_local:
                await asyncio.to_thread(deliver_local, queue_id, self.mail_from, self.rcpt_local, raw_msg)
            if self.rcpt_external:
                await asyncio.to_thread(deliver_external, self.mail_from, self.rcpt_external, raw_msg)
        except (OSError, smtplib.SMTPException) as e:
            await record({"event": "delivery_deferred", "queue_id": queue_id, "error": type(e).__name__})
            self.reset()
            await self.reply("451 4.3.0 Temporary delivery failure")
            return True
        await record({
            "event": "message_accepted", "queue_id": queue_id, "client_ip": self.client_ip,
            "auth_user": self.auth_user, "mail_from": self.mail_from,
            "rcpt_local_count": len(self.rcpt_local), "rcpt_external_count": len(self.rcpt_external),
            "rcpt_external_domains": sorted({split_domain(r) for r in self.rcpt_external}), "size": len(raw_msg),
        })
        self.reset()
        await self.reply(f"250 2.0.0 Ok: queued as {queue_id}")
        return True

    async def run(self) -> None:
        await self.reply(f"220 {HOSTNAME} ESMTP {SERVICE_ID} variant={VARIANT}")
        while True:
            line = await self.read_line()
            if line is None:
                return
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd in ("EHLO", "HELO"):
                await self.cmd_ehlo(arg, cmd == "EHLO")
            elif cmd == "AUTH":
                if not await self.cmd_auth(arg):
                    return
            elif cmd == "MAIL":
                await self.cmd_mail(arg)
            elif cmd == "RCPT":
                await self.cmd_rcpt(arg)
            elif cmd == "DATA":
                if not await self.cmd_data():
                    return
            elif cmd == "RSET":
                self.reset()
                await self.reply("250 2.0.0 Ok")
            elif cmd == "NOOP":
                await self.reply("250 2.0.0 Ok")
            elif cmd == "VRFY":
                await self.reply("252 2.5.2 Cannot VRFY user")
            elif cmd == "QUIT":
                await self.reply("221 2.0.0 Bye")
                return
            else:
                await self.reply("502 5.5.2 Command not recognized")


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    session = Session(reader, writer)
    try:
        await session.run()
    except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError, ValueError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    server = await asyncio.start_server(handle, LISTEN_HOST, LISTEN_PORT, limit=LINE_LIMIT * 4)
    print(json.dumps({"event": "startup", "service": SERVICE_ID, "server_id": SERVER_ID, "variant": VARIANT,
                      "port": LISTEN_PORT}), flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
