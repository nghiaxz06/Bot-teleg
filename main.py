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

# --- CẤU HÌNH ĐƯỜNG DẪN VOLUME ---
DATA_DIR = "/data"
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
DB_PATH = os.path.join(DATA_DIR, "history.db")

# Tạo thư mục nếu chưa có (để tránh lỗi khi mới deploy)
os.makedirs(UPLOAD_DIR, exist_ok=True)

SYSTEM_PROMPT = (
    "Mày là Chuyên gia Reverse Engineering (RE) iOS. Nhiệm vụ: hỗ trợ Nghiaxz Dev. "
    "QUY TẮC: "
    "1. TRẢ LỜI NGẮN GỌN, đi thẳng vào vấn đề. Không giảng đạo, không lải nhải lý thuyết dài dòng. "
    "2. Nếu người dùng hỏi 'học chưa', 'hiểu chưa', 'đọc được không', hãy trả lời thẳng thắn. "
    "3. KHÔNG BAO GIỜ nói 'Tôi là AI', 'Tôi có thể hướng dẫn bạn'. Xưng mày tao. "
    "4. Đi thẳng vào bản chất kỹ thuật."
)

_clients: Dict[str, AsyncOpenAI] = {}
user_locks: dict = {}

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
        f"Tao đã kết nối Database Volume 500MB.\n"
        f"/reset - Xoá sạch trí nhớ trong DB",
        parse_mode="HTML",
    )

async def reset(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    clear_history_db(user_id)
    await update.message.reply_text("🗑️ Đã xoá sạch lịch sử trong Database. Bắt đầu lại từ đầu!")

async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    doc = msg.document
    if not doc: return

    name = doc.file_name or "file"
    user_id = update.effective_user.id

    if not name.endswith((".ipa", ".apk", ".zip", ".dylib")):
        await msg.reply_text("⚠️ Chỉ hỗ trợ file .ipa, .apk, .zip, .dylib.")
        return

    msg_wait = await msg.reply_text(f"⏳ Đang tải file `{name}` lên server (Lưu vào Volume)...")
    
    try:
        f = await context.bot.get_file(doc.file_id)
        if f.file_size > MAX_TG_DOWNLOAD:
            await msg_wait.edit_text("❌ File quá lớn (giới hạn 30MB).")
            return
            
        # SỬA ĐƯỜNG DẪN LƯU FILE VÀO /data
        filepath = os.path.join(UPLOAD_DIR, name)
        
        buf = io.BytesIO()
        await f.download_to_memory(buf)
        with open(filepath, "wb") as file_out:
            file_out.write(buf.getvalue())
            
        await msg_wait.edit_text(
            f"✅ Đã nhận file: <code>{name}</code>\n"
            f"Dung lượng: {len(buf.getvalue()) / 1024 / 1024:.2f} MB\n"
            f"Lưu tại: <code>{filepath}</code>\n\n"
            f"Gõ lệnh `/run unzip {filepath} -d {UPLOAD_DIR}/extracted` để mổ xẻ!",
            parse_mode="HTML"
        )
        
    except Exception as e:
        await msg_wait.edit_text(f"❌ Lỗi tải file: {e}")


async def cmd_run(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text("Cú pháp: /run <lệnh_bash>")
        return
    cmd = " ".join(context.args)
    msg = await update.message.reply_text(f"⚙️ Đang chạy:\n`{cmd}`", parse_mode="Markdown")
    try:
        res = await asyncio.to_thread(subprocess.run, cmd, shell=True, capture_output=True, text=True, timeout=60)
        out = (res.stdout.strip() + "\n" + res.stderr.strip()).strip()
        if not out: out = "✅ Lệnh chạy xong, không có output."
        chunks = _split(out)
        await msg.edit_text(f"**[OUTPUT]**\n```\n{chunks[0]}\n```", parse_mode="Markdown")
    except Exception as e:
        await msg.edit_text(f"❌ Lỗi: {e}")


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

            history = get_history(user_id, MAX_HISTORY)
            history.append({"role": "user", "content": caption})
            
            messages = [{"role": "system", "content": SYSTEM_PROMPT + _skills_prompt()}] + history
            
            pname, mname, reply = await call_with_fallback(messages, placeholder)
            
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

# ─────────────────────── ADMINISTRATIVE DIVISIONS (lưu ở volume) ───────────────────────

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

# ─────────────────────── SKILLS TỪ PYPI (lưu ở volume) ───────────────────────

SKILL_DIR = os.path.join(DATA_DIR, "skills")
DEFAULT_SKILLS = ["watch-skill"]

def _sync_skill(name: str, force: bool = False) -> str:
    """Tải metadata + README của gói PyPI về SKILL_DIR/<name>/. Trả về summary."""
    import json
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
        raise ValueError("Tên gói không hợp lệ")
    d = os.path.join(SKILL_DIR, name.lower())
    info_path = os.path.join(d, "info.json")
    if not force and os.path.isfile(info_path):
        with open(info_path, encoding="utf-8") as fh:
            return json.load(fh).get("summary", "")
    r = requests.get(f"https://pypi.org/pypi/{name}/json", timeout=20)
    if r.status_code != 200:
        raise RuntimeError(f"PyPI trả về {r.status_code} cho {name}")
    info = r.json()["info"]
    os.makedirs(d, exist_ok=True)
    meta = {k: info.get(k) for k in ("name", "version", "summary", "home_page", "project_urls", "requires_python", "provides_extra")}
    with open(info_path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, ensure_ascii=False, indent=2)
    with open(os.path.join(d, "README.md"), "w", encoding="utf-8") as fh:
        fh.write(info.get("description") or "")
    return meta["summary"] or ""

def _skills_prompt() -> str:
    """Tóm tắt các skill đã học để nhét vào system prompt."""
    import json
    if not os.path.isdir(SKILL_DIR):
        return ""
    lines = []
    for n in sorted(os.listdir(SKILL_DIR)):
        p = os.path.join(SKILL_DIR, n, "info.json")
        if os.path.isfile(p):
            try:
                with open(p, encoding="utf-8") as fh:
                    m = json.load(fh)
                lines.append(f"- {m.get('name')} {m.get('version')}: {m.get('summary')}")
            except Exception:
                pass
    if not lines:
        return ""
    return "\nSKILL ĐÃ HỌC (chi tiết người dùng xem bằng /skill <tên>):\n" + "\n".join(lines)

async def learn_skill(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    arg = context.args[0] if context.args else DEFAULT_SKILLS[0]
    m = re.search(r"pypi\.org/project/([^/\s]+)", arg)
    name = m.group(1) if m else arg
    msg = await update.message.reply_text(f"Đang học {name}...")
    try:
        summary = await asyncio.to_thread(_sync_skill, name, True)
        await msg.edit_text(f"Đã học và lưu {name} vào {SKILL_DIR}.\n{summary}")
    except Exception as e:
        await msg.edit_text(f"⚠️ Lỗi: {e}")

async def show_skill(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not os.path.isdir(SKILL_DIR) or not os.listdir(SKILL_DIR):
        await update.message.reply_text("Chưa học skill nào. Dùng /learn_skill <tên gói PyPI>.")
        return
    if not context.args:
        await update.message.reply_text("Skill đã học:\n" + "\n".join(sorted(os.listdir(SKILL_DIR))))
        return
    p = os.path.join(SKILL_DIR, context.args[0].lower(), "README.md")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", context.args[0]) or not os.path.isfile(p):
        await update.message.reply_text("Chưa học skill này.")
        return
    with open(p, encoding="utf-8") as fh:
        text = fh.read()
    for c in _split(text[:7600]):
        await update.message.reply_text(c)


async def _post_init(app: Application) -> None:
    async def _bg():
        try:
            n = await asyncio.to_thread(_sync_divisions)
            if n: log.info("Đã lưu %d file đơn vị hành chính vào %s", n, DIV_DIR)
        except Exception as e:
            log.warning("Không tải được dữ liệu hành chính: %s", e)
        for sk in DEFAULT_SKILLS:
            try:
                await asyncio.to_thread(_sync_skill, sk)
            except Exception as e:
                log.warning("Không tải được skill %s: %s", sk, e)
    asyncio.create_task(_bg())


def main() -> None:
    if not BOT_TOKEN: raise SystemExit("Thiếu BOT_TOKEN")
    
    init_db()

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
    app.add_handler(CommandHandler("learn_skill", learn_skill))
    app.add_handler(CommandHandler("skill", show_skill))
    app.add_handler(CommandHandler("reset", reset))
    app.add_handler(CommandHandler("run", cmd_run))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))
    
    log.info("Bot Nghiaxz Dev chạy với Volume 500MB...")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)

if __name__ == "__main__":
    main()