FROM python:3.11-slim

# Cài đặt công cụ hệ thống, thư viện và telegram-bot-api
RUN apt-get update && apt-get install -y --no-install-recommends \
    ffmpeg \
    ca-certificates \
    curl \
    git \
    build-essential \
    cmake \
    libssl-dev \
    zlib1g-dev \
    libgflags-dev \
    libreadline-dev \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Tải bản pre-built telegram-bot-api hoặc cài đặt qua package (hoặc biên dịch nhanh)
# Để chạy ổn định, ta cài telegram-bot-api bản docker/linux
RUN curl -L https://github.com/tdlib/telegram-bot-api/releases/download/v7.10/telegram-bot-api-linux-amd64 -o /usr/local/bin/telegram-bot-api \
    && chmod +x /usr/local/bin/telegram-bot-api || true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/data

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /data/uploads /data/output /data/tg-api-server

# Script khởi chạy cả 2 tiến trình: Telegram Bot API server & Python Bot
RUN echo '#!/bin/bash\n\
echo "Starting Telegram Bot API Server on port 8081..."\n\
telegram-bot-api --local --api-id=${TELEGRAM_API_ID} --api-hash=${TELEGRAM_API_HASH} --http-port=8081 --dir=/data/tg-api-server --working-dir=/data/tg-api-server & \n\
\n\
# Đợi Server API khởi động\n\
for i in {1..10}; do\n\
    if curl -s http://localhost:8081 > /dev/null; then\n\
        echo "Telegram Bot API Server is up and running!"\n\
        break\n\
    fi\n\
    sleep 1\n\
done\n\
\n\
echo "Starting Python Telegram Bot..."\n\
exec python main.py\n\
' > /app/entrypoint.sh && chmod +x /app/entrypoint.sh

CMD ["/app/entrypoint.sh"]