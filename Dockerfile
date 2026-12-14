FROM python:3.11-slim AS api-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    git cmake g++ make libssl-dev zlib1g-dev gperf ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --recursive --depth 1 https://github.com/tdlib/telegram-bot-api.git /src \
    && mkdir -p /src/build && cd /src/build \
    && cmake -DCMAKE_BUILD_TYPE=Release .. \
    && cmake --build . --target telegram-bot-api -j"$(nproc)" \
    && strip /src/build/telegram-bot-api

FROM python:3.11-slim

COPY --from=api-builder /src/build/telegram-bot-api /usr/local/bin/telegram-bot-api

RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg curl ca-certificates libssl3 zlib1g \
    && rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /data/uploads /data/output /data/tg-api-server

RUN printf '#!/bin/sh\n\
if [ -n "$TELEGRAM_API_ID" ] && [ -n "$TELEGRAM_API_HASH" ]; then\n\
  telegram-bot-api --local --api-id="$TELEGRAM_API_ID" --api-hash="$TELEGRAM_API_HASH" --http-port=8081 --dir=/data/tg-api-server --temp-dir=/data/tg-api-server/tmp &\n\
  for i in 1 2 3 4 5 6 7 8 9 10; do\n\
    curl -s http://127.0.0.1:8081 >/dev/null 2>&1 && break\n\
    sleep 1\n\
  done\n\
fi\n\
exec python main.py\n' > /app/entrypoint.sh && chmod +x /app/entrypoint.sh

CMD ["/app/entrypoint.sh"]