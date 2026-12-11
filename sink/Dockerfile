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
CMD ["python3", "/app/sink.py"]
