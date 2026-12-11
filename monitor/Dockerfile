FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10027 labmon \
 && useradd --system --uid 10027 --gid labmon --no-create-home --shell /usr/sbin/nologin labmon \
 && mkdir -p /data \
 && chown -R labmon:labmon /data

WORKDIR /app
COPY monitor.py inventory.toml /app/

USER labmon
EXPOSE 8080
HEALTHCHECK --interval=2s --timeout=3s --retries=20 \
  CMD ["python3", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/ready', timeout=2).read()"]
CMD ["python3", "/app/monitor.py"]
