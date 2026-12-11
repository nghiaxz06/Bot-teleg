FROM python:3.11-slim

# Cài đặt ffmpeg, git, và các tool mod game/crack
RUN apt-get update && \
    apt-get install -y ffmpeg git unzip wget build-essential binwalk openjdk-17-jdk-headless && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Cài thêm frida-tools và các thư viện RE khác
RUN pip install frida-tools objection

# Tải Apktool (dùng để dịch ngược APK)
RUN wget https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool -O /usr/local/bin/apktool && \
    wget https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar -O /usr/local/bin/apktool.jar && \
    chmod +x /usr/local/bin/apktool /usr/local/bin/apktool.jar

COPY . .

CMD ["python", "main.py"]