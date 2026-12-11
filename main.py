import os
import io
import base64
import asyncio
import logging
import random
import time
import shutil
import subprocess
import tempfile
import sys
import requests
import re
import zipfile
import sqlite3
import lief
from bs4 import BeautifulSoup
from typing import Any, Dict, List, Optional, Tuple

from openai import AsyncOpenAI
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.constants import ChatAction
from telegram.ext import (
    Application,
    CommandHandler,
    MessageHandler,
    CallbackQueryHandler,
    ContextTypes,
    filters,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
log = logging.getLogger("mani")

# ─────────────────────────── CẤU HÌNH ───────────────────────────

BOT_TOKEN = os.getenv("BOT_TOKEN", "")

def _env_key(name: str, default: str) -> str:
    return os.getenv(name, "").strip() or default

GROQ_KEY = _env_key("GROQ_KEY", "")
GEMINI_KEY = _env_key("GEMINI_KEY", "")

PROVIDERS: List[Dict[str, Any]] = [
    {
        "name": "groq",
        "base": "https://api.groq.com/openai/v1",
        "key": GROQ_KEY,
        "text": ["llama-3.3-70b-versatile", "qwen/qwen3.8-27b"],
        "vision": ["llama-3.2-11b-vision-preview"],
        "max_tokens": 1500,
    },
    {
        "name": "gemini",
        "base": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "key": GEMINI_KEY,
        "text": ["gemini-flash-latest"],
        "vision": ["gemini-flash-latest"],
        "max_tokens": 1500,
    },
]

PROVIDERS = [p for p in PROVIDERS if p.get("key")]

MAX_TG_DOWNLOAD = 30 * 1024 * 1024
MAX_HISTORY = 10
MAX_REPLY_CHARS = 3800
REQUEST_TIMEOUT = 60.0

# --- CẤU HÌNH DB ---
# Nếu mày tạo Volume trên Railway mount vào /app/data thì DB sẽ nằm ở đây
DB_DIR = "data"
if not os.path.exists(DB_DIR):
    os.makedirs(DB_DIR)
DB_PATH = os.path.join(DB_DIR, "history.db")

SYSTEM_PROMPT = (
    "Mày là Chuyên gia Reverse Engineering (RE) iOS. Nhiệm vụ: hỗ trợ Nghiaxz Dev. "
    "QUY TẮC: "
    "1. TRẢ LỜI NGẮN GỌN, đi thẳng vào vấn đề. Không giảng đạo, không lải nhải lý thuyết dài dòng. "
    "2. Nếu người dùng hỏi 'học chưa', 'hiểu chưa', 'đọc được không', hãy trả lời thẳng thắn (VD: 'Rồi, tao đọc xong rồi. Repo này chứa data tỉnh thành, không có key'). "
    "3. KHÔNG BAO GIỜ nói 'Tôi là AI', 'Tôi có thể hướng dẫn bạn'. Xưng mày tao. "
    "4. Đi thẳng vào bản chất kỹ thuật."
)

_clients: Dict[str, AsyncOpenAI] = {}
user_locks: dict = {}
user_files: dict = {}

# ─────────────────────────── DATABASE MANAGER ───────────────────────────

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS chat_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            role TEXT,
            content TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

def save_message(user_id: int, role: str, content: str):
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO chat_history (user_id, role, content) VALUES (?, ?, ?)",
            (user_id, role, content)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        log.error(f"Lỗi lưu DB: {e}")

def get_history(user_id: int, limit: int = MAX_HISTORY) -> List[Dict[str, str]]:
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        # Lấy limit tin nhắn gần nhất (dùng subquery để lấy đúng thứ tự cũ -> mới)
        cursor.execute('''
            SELECT role, content FROM (
                SELECT role, content, timestamp FROM chat_history 
                WHERE user_id = ? ORDER BY id DESC LIMIT ?
            ) ORDER BY timestamp ASC
        ''', (user_id, limit))
        rows = cursor.fetchall()
        conn.close()
        return [{"role": row[0], "content": row[1]} for row in rows]
    except Exception as e:
        log.error(f"Lỗi đọc DB: {e}")
        return []

def clear_history_db(user_id: int):
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM chat_history WHERE user_id = ?", (user_id,))
        conn.commit()
        conn.close()
    except Exception as e:
        log.error(f"Lỗi xóa DB: {e}")

# ─────────────────────────── LOGIC GỌI AI ───────────────────────────

def _client(p: Dict[str, Any]) -> AsyncOpenAI:
    if p["name"] not in _clients:
        _clients[p["name"]] = AsyncOpenAI(
            api_key=p["key"], base_url=p["base"], timeout=REQUEST_TIMEOUT, max_retries=0,
        )
    return _clients[p["name"]]

def _lock(user_id: int) -> asyncio.Lock:
    if user_id not in user_locks:
        user_locks[user_id] = asyncio.Lock()
    return user_locks[user_id]

def _split(text: str, size: int = MAX_REPLY_CHARS) -> List[str]:
    if len(text) <= size:
        return [text]
    parts, buf = [], ""
    for line in text.split("\n"):
        if len(buf) + len(line) + 1 > size:
            if buf: parts.append(buf)
            while len(line) > size:
                parts.append(line[:size])
                line = line[size:]
            buf = line
        else:
            buf = f"{buf}\n{line}" if buf else line
    if buf: parts.append(buf)
    return parts

def _status_code(err: Exception) -> Optional[int]:
    for attr in ("status_code", "code"):
        v = getattr(err, attr, None)
        if isinstance(v, int): return v
    return None

async def _stream_once(provider: Dict[str, Any], model: str, messages: list, placeholder) -> str:
    buf = ""
    last_edit = 0.0
    client = _client(provider)
    stream = await client.chat.completions.create(
        model=model, messages=messages, stream=True, temperature=0.1,
        max_tokens=provider.get("max_tokens", 1500),
    )
    async for chunk in stream:
        if not getattr(chunk, "choices", None): continue
        piece = getattr(chunk.choices[0].delta, "content", None)
        if not piece: continue
        buf += piece
        now = time.monotonic()
        if len(buf) > 15 and (now - last_edit > 1.2):
            last_edit = now
            try: await placeholder.edit_text(buf[:MAX_REPLY_CHARS] + "...")
            except Exception: pass
    return buf.strip()

async def call_with_fallback(messages: list, placeholder) -> Tuple[str, str, str]:
    last_err = None
    for provider in PROVIDERS:
        for model in provider.get("text", []):
            for attempt in range(3):
                try:
                    text = await _stream_once(provider, model, messages, placeholder)
                    if text: return provider["name"], model, text
                except Exception as e:
                    last_err = e
                    if _status_code(e) not in (402, 429, 500, 502, 503, 504) and "timeout" not in str(e).lower():
                        break
                    await asyncio.sleep(min(1.5 * (2 ** attempt), 8))
    raise last_err or RuntimeError("Không provider nào trả lời được")

# ─────────────────────────── GITHUB REPO FETCHER ───────────────────────────

def _fetch_github_repo(repo_url: str) -> str:
    try:
        match = re.search(r'github\.com/([^/]+)/([^/]+)', repo_url)
        if not match: return "URL GitHub không hợp lệ."
        owner, repo = match.groups()
        repo = repo.replace(".git", "")

        api_url = f"https://api.github.com/repos/{owner}/{repo}"
        res = requests.get(api_url, timeout=10)
        if res.status_code != 200:
            return f"Lỗi truy cập repo: {res.status_code}."
        
        default_branch = res.json().get("default_branch", "main")
        tree_url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1"
        tree_res = requests.get(tree_url, timeout=10)
        if tree_res.status_code != 200:
            return f"Lỗi lấy cấu trúc thư mục: {tree_res.status_code}"

        tree = tree_res.json().get("tree", [])
        valid_exts = (".py", ".js", ".ts", ".go", ".rs", ".c", ".cpp", ".h", ".md", ".json", ".yml", ".yaml", ".txt", ".swift")
        files_to_fetch = [f for f in tree if f["type"] == "blob" and f["path"].endswith(valid_exts) and f.get("size", 0) < 20000]
        
        if not files_to_fetch:
            return "Repo này không có file code text nào."

        files_to_fetch.sort(key=lambda x: (0 if "readme" in x["path"].lower() else 1, len(x["path"])))
        files_to_fetch = files_to_fetch[:5]

        repo_content = f"📦 **Repo: {owner}/{repo}**\n\n"
        for f in files_to_fetch:
            raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{f['path']}"
            file_res = requests.get(raw_url, timeout=10)
            if file_res.status_code == 200:
                repo_content += f"--- File: {f['path']} ---\n{file_res.text}\n\n"
                
        return repo_content[:20000]

    except Exception as e:
        return f"Lỗi khi cào Repo: {e}"

# ─────────────────────────── HANDLERS ───────────────────────────

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        f"Xin chào <b>{update.effective_user.first_name}</b>! 👋\n"
        f"Tao đã kết nối Database. Trí nhớ của tao giờ là vĩnh cửu.\n"
        f"/reset - Xoá sạch trí nhớ trong DB",
        parse_mode="HTML",
    )

async def reset(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    clear_history_db(user_id)
    await update.message.reply_text("🗑️ Đã xoá sạch lịch sử trong Database. Bắt đầu lại từ đầu!")

async def chat_ai(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not msg.text: return
    user_id = update.effective_user.id
    caption = msg.text.strip()

    async with _lock(user_id):
        placeholder = await msg.reply_text("🤔 Đang xử lý...")
        try:
            urls = re.findall(r'(https?://github\.com/[^\s]+)', caption)
            if urls:
                await placeholder.edit_text("🌐 Đang cào dữ liệu Repo...")
                for url in urls:
                    repo_data = await asyncio.to_thread(_fetch_github_repo, url)
                    caption = f"Dữ liệu Repo:\n{repo_data}\n\nYêu cầu của tao: {caption}"

            # LẤY LỊCH SỬ TỪ DATABASE
            history = get_history(user_id, MAX_HISTORY)
            
            # Thêm câu hỏi hiện tại
            history.append({"role": "user", "content": caption})
            
            messages = [{"role": "system", "content": SYSTEM_PROMPT}] + history
            
            pname, mname, reply = await call_with_fallback(messages, placeholder)
            
            # LƯU CẢ CÂU HỎI VÀ CÂU TRẢ LỜI VÀO DATABASE
            save_message(user_id, "user", caption)
            save_message(user_id, "assistant", reply)

            chunks = _split(reply)
            try:
                await placeholder.edit_text(chunks[0], parse_mode="Markdown")
            except Exception:
                await placeholder.edit_text(chunks[0])
                
            for c in chunks[1:]:
                try:
                    await msg.reply_text(c, parse_mode="Markdown")
                except Exception:
                    await msg.reply_text(c)
                    
        except Exception as e:
            await placeholder.edit_text(f"⚠️ Lỗi: {e}")

def main() -> None:
    if not BOT_TOKEN: raise SystemExit("Thiếu BOT_TOKEN")
    
    # Khởi tạo bảng Database
    init_db()

    app = (
        Application.builder()
        .token(BOT_TOKEN)
        .connect_timeout(15)
        .read_timeout(60)
        .write_timeout(60)
        .pool_timeout(10)
        .build()
    )
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("reset", reset))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))
    
    log.info("Bot Nghiaxz Dev DB Version đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)

if __name__ == "__main__":
    main()