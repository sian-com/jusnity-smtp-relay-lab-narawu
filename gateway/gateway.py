#!/usr/bin/env python3
"""lab_gateway：教材用の「ホストからの入口」役（TCP の転送だけをする）。

mta と monitor は internal ネットワーク（lab_core）にだけ置き、インターネットへは出られない。
ホストの 127.0.0.1 から届いた接続を、この転送役だけが受けて中へ渡す。
  2525 → mta:2525（SMTP）
  8080 → monitor:8080（監視の HTTP）
中身（SMTP のコマンドや HTTP の本文）は読まず、記録もしない。転送先は下の固定値だけ。
"""
import asyncio
import json
import os

ROUTES = {
    2525: ("mta", 2525),
    8080: ("monitor", 8080),
}
MAX_CONNS = int(os.environ.get("GATEWAY_MAX_CONNS", "64"))
IDLE_TIMEOUT = 150
CONNECT_TIMEOUT = 5

_slots = asyncio.Semaphore(MAX_CONNS)


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await asyncio.wait_for(reader.read(65536), IDLE_TIMEOUT)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except (OSError, RuntimeError):
            pass


def make_handler(target: tuple[str, int]):
    async def handle(c_reader: asyncio.StreamReader, c_writer: asyncio.StreamWriter) -> None:
        if _slots.locked():
            c_writer.close()
            return
        async with _slots:
            u_writer = None
            try:
                u_reader, u_writer = await asyncio.wait_for(asyncio.open_connection(*target), CONNECT_TIMEOUT)
                await asyncio.gather(pipe(c_reader, u_writer), pipe(u_reader, c_writer))
            except (asyncio.TimeoutError, OSError):
                pass
            finally:
                for w in (c_writer, u_writer):
                    if w is not None:
                        try:
                            w.close()
                            await w.wait_closed()
                        except Exception:
                            pass
    return handle


async def main() -> None:
    servers = [await asyncio.start_server(make_handler(t), "0.0.0.0", p) for p, t in ROUTES.items()]
    print(json.dumps({"event": "startup", "service": "jusnity-lab-gateway",
                      "routes": {str(p): f"{h}:{tp}" for p, (h, tp) in ROUTES.items()}}), flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
