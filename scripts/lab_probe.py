#!/usr/bin/env python3
"""reproduce.sh / verify_fixed.sh が使う小さな検査用の道具（ホスト側で動かす）。

宛先は 127.0.0.1 の教材ラボだけ。外部ドメイン宛てのメールは、ラボの中の sink に届くだけで、
インターネットへは出ない。第三者のサーバに向けて使わないこと。
  python3 scripts/lab_probe.py wait-ready <variant>
"""
import json
import os
import re
import smtplib
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

HOST = "127.0.0.1"
PORT = int(os.environ.get("LAB_PORT", "21060"))
MON_PORT = int(os.environ.get("LAB_MONITOR_PORT", "21061"))
MON = f"http://{HOST}:{MON_PORT}"
SERVICE_ID = "jusnity-smtp-relay-lab"
MONITOR_ID = "jusnity-relay-monitor-lab"

# 教材用のデモ資格情報（架空）
PASSWORDS = {
    "yamada.taro": "Demo-Pass-Yamada-01",
    "sato.hanako": "Demo-Pass-Sato-02",
    "suzuki.ichiro": "Demo-Pass-Suzuki-03",
}
ACCEPT = (250, 251)


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr, flush=True)
    sys.exit(1)


def http(method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, str]:
    req = urllib.request.Request(f"{MON}{path}", data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (OSError, urllib.error.URLError) as e:
        return -1, f"ERR: {e}"


def http_json(path: str) -> dict:
    st, body = http("GET", path)
    if st != 200:
        fail(f"GET {path} -> {st} {body[:200]}")
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        fail(f"GET {path} returned non-JSON: {body[:200]}")


def banner() -> str:
    with socket.create_connection((HOST, PORT), timeout=3) as s:
        s.settimeout(3)
        data = s.recv(512).decode("utf-8", "replace")
        try:
            s.sendall(b"QUIT\r\n")
        except OSError:
            pass
    return data


def wait_ready(variant: str, tries: int = 45) -> None:
    for _ in range(tries):
        try:
            b = banner()
        except OSError:
            b = ""
        if b:
            if SERVICE_ID not in b:
                fail(f"port {PORT} is served by another service (banner={b.strip()!r})")
            if f"variant={variant}" not in b:
                fail(f"expected variant={variant}, banner={b.strip()!r}")
            st, body = http("GET", "/ready")
            if st == 200:
                try:
                    d = json.loads(body)
                except json.JSONDecodeError:
                    d = {}
                if d.get("service") != MONITOR_ID:
                    fail(f"port {MON_PORT} is served by another service: {body[:200]}")
                print(f"READY: {b.strip()} / monitor={d.get('service')}")
                return
        time.sleep(1)
    fail(f"{SERVICE_ID} ({variant}) did not become ready on {HOST}:{PORT} / {MON_PORT}")


def compose_json(service: str, *cmd: str):
    p = subprocess.run(["docker", "compose", "exec", "-T", service, *cmd], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        fail(f"docker compose exec {service} failed rc={p.returncode}: {p.stderr.strip()[-300:]}")
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        fail(f"unexpected output from {service}: {p.stdout[-300:]}")


def sink_records() -> list[dict]:
    return compose_json("sink", "python3", "/app/sink.py", "--dump")


def delivered(marker: str) -> list[dict]:
    return [r for r in sink_records() if r.get("marker") == marker]


def mta_alerts() -> list[dict]:
    code = ("import json,os; p='/data/alerts.jsonl'; "
            "print(json.dumps([json.loads(l) for l in open(p, encoding='utf-8') if l.strip()] if os.path.exists(p) else []))")
    return compose_json("mta", "python3", "-c", code)


def new_marker() -> str:
    return "LABM-" + uuid.uuid4().hex[:12]


def build_msg(mail_from: str, rcpts: list[str], marker: str) -> str:
    to = ", ".join(f"<{r}>" for r in rcpts)
    return (f"From: <{mail_from}>\r\nTo: {to}\r\nSubject: lab probe {marker}\r\n"
            f"X-Lab-Marker: {marker}\r\nMessage-ID: <{marker}@probe.example.com>\r\n\r\n"
            f"This is a lab probe message ({marker}).\r\n")


class Client:
    """1本の SMTP 接続。応答コードを記録し、拒否を例外にしない。"""

    def __init__(self):
        self.s = smtplib.SMTP(HOST, PORT, local_hostname="probe.example.com", timeout=15)
        code, _ = self.s.ehlo()
        if code != 250:
            fail(f"EHLO failed: {code}")

    def login(self, user: str, password: str) -> int:
        try:
            code, _ = self.s.login(user, password)
            return code
        except smtplib.SMTPAuthenticationError as e:
            return e.smtp_code
        except smtplib.SMTPServerDisconnected:
            return -1

    def raw(self, cmd: str, arg: str = "") -> int:
        code, _ = self.s.docmd(cmd, arg)
        return code

    def send(self, mail_from: str, rcpts: list[str], marker: str | None = None) -> dict:
        marker = marker or new_marker()
        res = {"marker": marker, "mail": None, "rcpt": {}, "data": None, "queue_id": None}
        try:
            code, _ = self.s.mail(mail_from)
            res["mail"] = code
            if code != 250:
                self.s.rset()
                return res
            for r in rcpts:
                c, _ = self.s.rcpt(r)
                res["rcpt"][r] = c
            if not any(c in ACCEPT for c in res["rcpt"].values()):
                self.s.rset()
                return res
            code, msg = self.s.data(build_msg(mail_from, rcpts, marker))
            res["data"] = code
            m = re.search(r"queued as ([A-Z0-9]+)", msg.decode("utf-8", "replace"))
            res["queue_id"] = m.group(1) if m else None
        except smtplib.SMTPDataError as e:
            res["data"] = e.smtp_code
        except (smtplib.SMTPServerDisconnected, OSError) as e:
            res["error"] = type(e).__name__
        return res

    def close(self) -> None:
        try:
            self.s.quit()
        except Exception:
            pass


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "wait-ready":
        wait_ready(sys.argv[2])
    else:
        print(__doc__)
        sys.exit(2)
