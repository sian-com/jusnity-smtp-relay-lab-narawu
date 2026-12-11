FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10026 labsink \
 && useradd --system --uid 10026 --gid labsink --no-create-home --shell /usr/sbin/nologin labsink \
 && mkdir -p /data \
 && chown -R labsink:labsink /data

WORKDIR /app
COPY sink.py /app/

USER labsink
EXPOSE 2526
HEALTHCHECK --interval=2s --timeout=3s --retries=20 \
  CMD ["python3", "-c", "import socket; s=socket.create_connection(('127.0.0.1', 2526), 2); b=s.recv(200); s.sendall(b'QUIT\\r\\n'); raise SystemExit(0 if b.startswith(b'220') else 1)"]
CMD ["python3", "/app/sink.py"]
