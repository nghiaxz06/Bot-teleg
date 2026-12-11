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
        "max_tokens": 1500, # Giảm xuống để nó đéo nói dai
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
MAX_HISTORY = 20
MAX_REPLY_CHARS = 3800
REQUEST_TIMEOUT = 60.0

# --- ÉP AI PHẢI TRẢ LỜI NGẮN GỌN, KHÔNG GIẢNG ĐẠO ---
SYSTEM_PROMPT = (
    "Mày là Chuyên gia Reverse Engineering (RE) iOS. Nhiệm vụ: hỗ trợ Nghiaxz Dev. "
    "QUY TẮC SỐNG CÒN: "
    "1. TRẢ LỜI CỰC KỲ NGẮN GỌN. Đi thẳng vào vấn đề, tối đa 3-4 câu. "
    "2. TUYỆT ĐỐI KHÔNG giảng giải lý thuyết, không viết code mẫu Swift/JSON dài dòng nếu không được yêu cầu. "
    "3. Khi nhận được code/dữ liệu từ người dùng, chỉ cần báo cáo kết quả tóm tắt (VD: 'Repo này chứa dữ liệu tỉnh thành, không có key' hoặc 'Đã đọc xong file, đây là lỗ hổng...'). "
    "4. KHÔNG BAO GIỜ nói 'Tôi là AI', 'Tôi có thể hướng dẫn bạn'. Chỉ đưa ra kết quả. Xưng mày tao."
)

_clients: Dict[str, AsyncOpenAI] = {}
user_histories: dict = {}
user_locks: dict = {}
user_files: dict = {}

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
        model=model, messages=messages, stream=True, temperature=0.1, # Hạ temp để bớt ảo giác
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
        files_to_fetch = files_to_fetch[:5] # Chỉ lấy 5 file để AI đỡ bị ngộp

        repo_content = f"📦 **Repo: {owner}/{repo}**\n\n"
        for f in files_to_fetch:
            raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{f['path']}"
            file_res = requests.get(raw_url, timeout=10)
            if file_res.status_code == 200:
                repo_content += f"--- File: {f['path']} ---\n{file_res.text}\n\n"
                
        return repo_content[:20000] # Giới hạn độ dài data nạp vào

    except Exception as e:
        return f"Lỗi khi cào Repo: {e}"


# ─────────────────────────── HANDLERS ───────────────────────────

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        f"Xin chào <b>{update.effective_user.first_name}</b>! 👋\n"
        f"Gửi link GitHub, tao sẽ tự động cào code về học (ngắn gọn).\n"
        f"Gửi file .ipa để tao mổ xẻ, quét key.",
        parse_mode="HTML",
    )

async def chat_ai(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not msg.text: return
    user_id = update.effective_user.id
    caption = msg.text.strip()

    async with _lock(user_id):
        placeholder = await msg.reply_text("🤔 Đang phân tích...")
        try:
            urls = re.findall(r'(https?://github\.com/[^\s]+)', caption)
            if urls:
                await placeholder.edit_text("🌐 Đang cào dữ liệu Repo...")
                for url in urls:
                    repo_data = await asyncio.to_thread(_fetch_github_repo, url)
                    # Gộp thẳng data vào prompt, ép AI phải đọc
                    caption = f"Dữ liệu Repo:\n{repo_data}\n\nYêu cầu của tao: {caption}"

            messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": caption}]
            pname, mname, reply = await call_with_fallback(messages, placeholder)
            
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

# ─────────────────────── ADMINISTRATIVE DIVISIONS (lưu ở volume) ───────────────────────

DATA_DIR = os.getenv("DATA_DIR", "/data")
if not (os.path.isdir(DATA_DIR) and os.access(DATA_DIR, os.W_OK)):
    DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DIV_DIR = os.path.join(DATA_DIR, "admin_divisions")
DIV_REPO = "kamikazechaser/administrative-divisions-db"

def _sync_divisions(force: bool = False) -> int:
    """Tải api/*.json của repo về DIV_DIR. Trả về số file đã lưu."""
    os.makedirs(DIV_DIR, exist_ok=True)
    if not force and any(f.endswith(".json") for f in os.listdir(DIV_DIR)):
        return 0
    tree = requests.get(
        f"https://api.github.com/repos/{DIV_REPO}/git/trees/master?recursive=1", timeout=20
    ).json().get("tree", [])
    saved = 0
    for f in tree:
        p = f["path"]
        if f["type"] != "blob" or not p.startswith("api/") or not p.endswith(".json"):
            continue
        r = requests.get(f"https://raw.githubusercontent.com/{DIV_REPO}/master/{p}", timeout=20)
        if r.status_code == 200:
            with open(os.path.join(DIV_DIR, os.path.basename(p)), "wb") as fh:
                fh.write(r.content)
            saved += 1
    return saved

def _load_division(code: str) -> Optional[list]:
    code = code.upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        return None
    path = os.path.join(DIV_DIR, f"{code}.json")
    if not os.path.isfile(path):
        return None
    import json
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)

async def learn_divisions(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    m = await update.message.reply_text("Đang tải dữ liệu đơn vị hành chính...")
    try:
        n = await asyncio.to_thread(_sync_divisions, True)
        await m.edit_text(f"Đã học và lưu {n} quốc gia vào {DIV_DIR}.")
    except Exception as e:
        await m.edit_text(f"⚠️ Lỗi: {e}")

async def divisions(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text("Dùng: /div <mã quốc gia 2 chữ> [từ khóa]. VD: /div VN, /div KE nai")
        return
    try:
        await asyncio.to_thread(_sync_divisions)
    except Exception as e:
        await update.message.reply_text(f"⚠️ Lỗi tải dữ liệu: {e}")
        return
    items = _load_division(context.args[0])
    if items is None:
        await update.message.reply_text("Không có dữ liệu cho mã này.")
        return
    kw = " ".join(context.args[1:]).lower()
    if kw:
        items = [i for i in items if kw in str(i).lower()]
    text = f"{context.args[0].upper()}: {len(items)} đơn vị\n" + "\n".join(map(str, items))
    for c in _split(text):
        await update.message.reply_text(c)

async def _post_init(app: Application) -> None:
    async def _bg():
        try:
            n = await asyncio.to_thread(_sync_divisions)
            if n: log.info("Đã lưu %d file đơn vị hành chính vào %s", n, DIV_DIR)
        except Exception as e:
            log.warning("Không tải được dữ liệu hành chính: %s", e)
    asyncio.create_task(_bg())


def main() -> None:
    if not BOT_TOKEN: raise SystemExit("Thiếu BOT_TOKEN")
    
    app = (
        Application.builder()
        .token(BOT_TOKEN)
        .connect_timeout(15)
        .read_timeout(60)
        .write_timeout(60)
        .pool_timeout(10)
        .post_init(_post_init)
        .build()
    )
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("learn_divisions", learn_divisions))
    app.add_handler(CommandHandler("div", divisions))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))
    
    log.info("Bot Nghiaxz Dev Repo Learner đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)

if __name__ == "__main__":
    main()