FROM python:3.11-slim

# Cài đặt các gói hệ thống cần thiết (Bổ sung build-essential và g++ cho LIEF)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    git \
    wget \
    unzip \
    zip \
    ffmpeg \
    binwalk \
    default-jre \
    build-essential \
    g++ \
    gcc && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Cài đặt Apktool
RUN wget https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool -O /usr/local/bin/apktool && \
    wget https://github.com/iBotPeaches/Apktool/releases/download/v2.9.3/apktool_2.9.3.jar -O /usr/local/bin/apktool.jar && \
    chmod +x /usr/local/bin/apktool /usr/local/bin/apktool.jar

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install --no-cache-dir frida-tools

COPY . .

CMD ["python", "main.py"]