FROM python:3.11-slim

# Cài đặt các gói hệ thống cơ bản, java để chạy apktool, và ffmpeg
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    git \
    wget \
    unzip \
    ffmpeg \
    binwalk \
    default-jre \
    build-essential && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

# Cài đặt Apktool bản mới nhất
RUN wget https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool -O /usr/local/bin/apktool && \
    wget https://github.com/iBotPeaches/Apktool/releases/download/v2.9.3/apktool_2.9.3.jar -O /usr/local/bin/apktool.jar && \
    chmod +x /usr/local/bin/apktool /usr/local/bin/apktool.jar

# Set thư mục làm việc
WORKDIR /app

# Copy requirements và cài đặt
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Cài thêm frida-tools và objection (dùng để hook/mod app iOS/Android)
RUN pip install --no-cache-dir frida-tools objection

# Copy toàn bộ source code
COPY . .

# Chạy bot
CMD ["python", "main.py"]