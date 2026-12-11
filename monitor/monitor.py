#!/usr/bin/env python3
"""lab_monitor：教材用の「中央の監視サーバ」役。

中央の担当が把握しているサーバの台帳（inventory.toml）と、各サーバから送られてくる
送信ログ（イベント）を集める。台帳に載っていないサーバ、送信用トークンが合わないサーバの
イベントは受け取らない。
  GET  /ready                    固有のヘルス識別子
  GET  /                         台帳とイベント件数の画面
  GET  /api/inventory            台帳（送信用トークンは返さない）
  GET  /api/events?server_id=..  受け取ったイベント（新しい順に最大200件）
  GET  /api/alerts               種類が alert のイベント
  POST /api/ingest               イベントの受け取り（Authorization: Bearer <token>）
メモリ上に持つイベントは直近 MAX_EVENTS 件まで。閲覧 API の認証、events.jsonl の保持期限・
ローテーションは教材の範囲外（README の「範囲外」を参照）。
"""
import hmac
import html
import json
import os
import threading
import time
import tomllib
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

SERVICE_ID = "jusnity-relay-monitor-lab"
INVENTORY_PATH = os.environ.get("MONITOR_INVENTORY", "/app/inventory.toml")
DATA_DIR = os.environ.get("MONITOR_DATA_DIR", "/data")
EVENTS_PATH = os.path.join(DATA_DIR, "events.jsonl")
PORT = int(os.environ.get("MONITOR_PORT", "8080"))
MAX_BODY = 64 * 1024
MAX_EVENTS = int(os.environ.get("MONITOR_MAX_EVENTS", "10000"))
PUBLIC_FIELDS = ("server_id", "role", "owner_unit", "admin_contact", "monitored")

with open(INVENTORY_PATH, "rb") as _f:
    SERVERS = {s["server_id"]: s for s in tomllib.load(_f).get("servers", [])}

_lock = threading.Lock()
EVENTS: deque[dict] = deque(maxlen=MAX_EVENTS)  # 古いものから捨てる（メモリを使い切らない）
if os.path.exists(EVENTS_PATH):
    with open(EVENTS_PATH, encoding="utf-8") as _f:
        EVENTS.extend(json.loads(line) for line in _f if line.strip())


def public_inventory() -> list[dict]:
    return [{k: s.get(k) for k in PUBLIC_FIELDS} for s in SERVERS.values()]


def events_for(server_id: str | None) -> list[dict]:
    with _lock:
        rows = [e for e in EVENTS if server_id is None or e.get("server_id") == server_id]
    return rows


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-monitor"
    sys_version = ""

    def log_message(self, fmt, *args):  # アクセスログは標準出力へ1行で
        print(json.dumps({"event": "http", "client": self.client_address[0], "line": fmt % args}), flush=True)

    def send_json(self, status: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/ready":
            self.send_json(200, {"service": SERVICE_ID, "servers_registered": len(SERVERS)})
        elif u.path == "/api/inventory":
            self.send_json(200, {"servers": public_inventory()})
        elif u.path == "/api/events":
            sid = (q.get("server_id") or [None])[0]
            rows = events_for(sid)
            self.send_json(200, {"server_id": sid, "count": len(rows), "events": rows[-200:][::-1]})
        elif u.path == "/api/alerts":
            rows = [e for e in events_for(None) if e.get("event") == "alert"]
            self.send_json(200, {"count": len(rows), "alerts": rows[-200:][::-1]})
        elif u.path == "/":
            self.send_html()
        else:
            self.send_json(404, {"detail": "not_found"})

    def do_POST(self):
        if urlparse(self.path).path != "/api/ingest":
            self.send_json(404, {"detail": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length <= 0 or length > MAX_BODY:
            self.send_json(400, {"detail": "bad_length"})
            return
        try:
            event = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_json(400, {"detail": "bad_json"})
            return
        if not isinstance(event, dict):
            self.send_json(400, {"detail": "bad_json"})
            return
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        entry = SERVERS.get(str(event.get("server_id", "")))
        if (not entry or not entry.get("monitored") or not token
                or not hmac.compare_digest(token, str(entry.get("ingest_token", "")))):
            print(json.dumps({"event": "ingest_rejected", "server_id": str(event.get("server_id", ""))[:64]}), flush=True)
            self.send_json(403, {"detail": "unregistered_or_bad_token"})
            return
        event["received_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with _lock:
            EVENTS.append(event)
            with open(EVENTS_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(event, ensure_ascii=False) + "\n")
        self.send_json(202, {"detail": "accepted"})

    def send_html(self) -> None:
        rows = []
        for s in public_inventory():
            n = len(events_for(s["server_id"]))
            rows.append("<tr>" + "".join(f"<td>{html.escape(str(s.get(k)))}</td>" for k in PUBLIC_FIELDS)
                        + f"<td>{n}</td></tr>")
        alerts = [e for e in events_for(None) if e.get("event") == "alert"]
        body = f"""<!doctype html><html lang="ja"><head><meta charset="utf-8"><title>lab monitor</title></head>
<body><h1>中央の監視（教材）</h1>
<h2>台帳に載っているサーバ</h2>
<table border="1"><tr><th>server_id</th><th>role</th><th>owner_unit</th><th>admin_contact</th><th>monitored</th><th>events</th></tr>
{''.join(rows)}</table>
<h2>警報（alert）</h2><p>{len(alerts)} 件</p></body></html>""".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    os.makedirs(DATA_DIR, exist_ok=True)
    print(json.dumps({"event": "startup", "service": SERVICE_ID, "servers": list(SERVERS)}), flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
