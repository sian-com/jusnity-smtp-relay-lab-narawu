#!/usr/bin/env python3
"""lab_outside_mx：教材用の「外部の受信サーバ」役。

lab_dept_mta が外部ドメイン宛てに中継したメールを受け取り、届いた記録だけを残す。
閉じた Docker ネットワーク（internal）の中にだけ置き、ホストへは公開しない。
  python3 /app/sink.py          受信サーバとして起動
  python3 /app/sink.py --dump   届いた記録を JSON 配列で表示（検証スクリプト用）
"""
import asyncio
import json
import os
import sys
import time
from email.parser import BytesHeaderParser

DATA_DIR = os.environ.get("SINK_DATA_DIR", "/data")
LOG_PATH = os.path.join(DATA_DIR, "delivered.jsonl")
PORT = int(os.environ.get("SINK_PORT", "2526"))
HOSTNAME = "lab-outside-mx.example.com"


def dump() -> None:
    items = []
    if os.path.exists(LOG_PATH):
        with open(LOG_PATH, encoding="utf-8") as f:
            items = [json.loads(line) for line in f if line.strip()]
    print(json.dumps(items, ensure_ascii=False))


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    async def reply(line: str) -> None:
        writer.write((line + "\r\n").encode())
        await writer.drain()

    mail_from, rcpts = None, []
    try:
        await reply(f"220 {HOSTNAME} ESMTP jusnity-lab-sink")
        while True:
            raw = await asyncio.wait_for(reader.readline(), 60)
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            cmd = line[:4].upper()
            if cmd in ("EHLO", "HELO"):
                await reply(f"250-{HOSTNAME}" if cmd == "EHLO" else f"250 {HOSTNAME}")
                if cmd == "EHLO":
                    await reply("250 8BITMIME")
            elif cmd == "MAIL":
                mail_from, rcpts = line.split(":", 1)[1].strip().split(" ")[0].strip("<>"), []
                await reply("250 2.1.0 Ok")
            elif cmd == "RCPT":
                rcpts.append(line.split(":", 1)[1].strip().split(" ")[0].strip("<>"))
                await reply("250 2.1.5 Ok")
            elif cmd == "DATA":
                await reply("354 Go ahead")
                chunks = []
                while True:
                    d = await asyncio.wait_for(reader.readline(), 60)
                    if not d:
                        return
                    if d in (b".\r\n", b".\n"):
                        break
                    chunks.append(d[1:] if d.startswith(b"..") else d)
                msg = BytesHeaderParser().parsebytes(b"".join(chunks))
                rec = {
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "mail_from": mail_from,
                    "rcpts": rcpts,
                    "from_header": str(msg.get("From", "")),
                    "subject": str(msg.get("Subject", "")),
                    "marker": str(msg.get("X-Lab-Marker", "")),
                    "received": [str(x) for x in (msg.get_all("Received") or [])],
                }
                with open(LOG_PATH, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                mail_from, rcpts = None, []
                await reply("250 2.0.0 Ok: delivered")
            elif cmd == "RSET":
                mail_from, rcpts = None, []
                await reply("250 2.0.0 Ok")
            elif cmd == "QUIT":
                await reply("221 2.0.0 Bye")
                return
            else:
                await reply("250 2.0.0 Ok")
    except (asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()


async def main() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    server = await asyncio.start_server(handle, "0.0.0.0", PORT)
    print(json.dumps({"event": "startup", "service": "jusnity-lab-sink", "port": PORT}), flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    if "--dump" in sys.argv:
        dump()
    else:
        asyncio.run(main())
