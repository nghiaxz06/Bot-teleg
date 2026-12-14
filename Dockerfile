FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    DATA_DIR=/data

WORKDIR /app

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    ffmpeg curl ca-certificates unzip zip \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /data/uploads /data/output /app/data

HEALTHCHECK --interval=60s --timeout=10s --start-period=20s \
  CMD python -c "import os,sys; sys.exit(0 if os.path.exists('/data') else 1)"

CMD ["python", "bot.py"]