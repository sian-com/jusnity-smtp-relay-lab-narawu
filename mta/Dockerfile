FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10025 labmta \
 && useradd --system --uid 10025 --gid labmta --no-create-home --shell /usr/sbin/nologin labmta \
 && mkdir -p /data/mailbox \
 && chown -R labmta:labmta /data

WORKDIR /app
COPY server.py mta.toml users.toml /app/

USER labmta
EXPOSE 2525
HEALTHCHECK --interval=2s --timeout=3s --retries=20 \
  CMD ["python3", "-c", "import socket; s=socket.create_connection(('127.0.0.1', 2525), 2); b=s.recv(200); s.sendall(b'QUIT\\r\\n'); raise SystemExit(0 if b.startswith(b'220') else 1)"]
CMD ["python3", "/app/server.py"]
