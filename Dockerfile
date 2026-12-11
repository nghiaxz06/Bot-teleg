FROM python:3.11-slim

# Cài đặt ffmpeg và các thư viện hệ thống cần thiết
RUN apt-get update && \
    apt-get install -y ffmpeg && \
    rm -rf /var/lib/apt/lists/*

# Set thư mục làm việc
WORKDIR /app

# Copy file requirements và cài đặt
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy toàn bộ source code vào
COPY . .

# Chạy bot
CMD ["python", "main.py"]