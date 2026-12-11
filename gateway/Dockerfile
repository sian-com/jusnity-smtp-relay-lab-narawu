FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system --gid 10028 labgw \
 && useradd --system --uid 10028 --gid labgw --no-create-home --shell /usr/sbin/nologin labgw

WORKDIR /app
COPY gateway.py /app/

USER labgw
EXPOSE 2525 8080
CMD ["python3", "/app/gateway.py"]
