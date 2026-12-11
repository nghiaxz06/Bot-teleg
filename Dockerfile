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
import json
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
        "max_tokens": 3500,
    },
    {
        "name": "gemini",
        "base": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "key": GEMINI_KEY,
        "text": ["gemini-flash-latest"],
        "vision": ["gemini-flash-latest"],
        "max_tokens": 3500,
    },
]

PROVIDERS = [p for p in PROVIDERS if p.get("key")]

MAX_TG_DOWNLOAD = 30 * 1024 * 1024
MAX_HISTORY = 10
MAX_REPLY_CHARS = 3800
REQUEST_TIMEOUT = 60.0

DATA_DIR = "/data"
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
DB_PATH = os.path.join(DATA_DIR, "history.db")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# --- FIX PROMPT: NHẬN THỨC QUYỀN HẠN SERVER ---
BASE_SYSTEM_PROMPT = (
    "Mày là Chuyên gia Reverse Engineering (RE) iOS. Nhiệm vụ: hỗ trợ Nghiaxz Dev. "
    "Mày ĐANG CHẠY TRÊN MỘT MÁY CHỦ LINUX (Server), có cài sẵn Python, LIEF, Frida và quyền chạy lệnh shell (/run). "
    "Mày CÓ KHẢ NĂNG đọc/ghi/sửa file trực tiếp trên server này, không phải chỉ là AI text-based vô dụng. "
    "Nếu người dùng muốn patch file IPA, hãy hướng dẫn họ dùng lệnh /run để chạy script Python (sử dụng thư viện LIEF) do mày viết ra. "
    "Tuyệt đối KHÔNG BAO GIỜ NÓI: 'Tao không có quyền truy cập file', 'Tao là AI text-based'. "
    "QUY TẮC: TRẢ LỜI NGẮN GỌN, đi thẳng vào vấn đề. Xưng mày tao."
)

SKILL_PROMPTS = {
    "frida": "\nKỸ NĂNG: Viết script Frida (JavaScript) để hook hàm, bypass jailbreak, bypass SSL pinning, hoặc dump key.",
    "theos": "\nKỸ NĂNG: Viết code Theos (Logos - Objective-C) để tạo Tweak .dylib mod game/app.",
    "lief": "\nKỸ NĂNG: Dùng Python LIEF để patch binary, tìm offset, hook hàm ARM64. Sinh ra script Python chạy trên server.",
    "exploit": "\nKỸ NĂNG: Phân tích lỗ hổng bảo mật, tìm cách bypass anti-cheat, anti-debug."
}

_clients: Dict[str, AsyncOpenAI] = {}
user_locks: dict = {}
user_skills: dict = {}

# ─────────────────────────── DATABASE & LOGIC ───────────────────────────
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
        cursor.execute("INSERT INTO chat_history (user_id, role, content) VALUES (?, ?, ?)", (user_id, role, content))
        conn.commit()
        conn.close()
    except: pass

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
    except: return []

def clear_history_db(user_id: int):
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM chat_history WHERE user_id = ?", (user_id,))
        conn.commit()
        conn.close()
    except: pass

def _client(p: Dict[str, Any]) -> AsyncOpenAI:
    if p["name"] not in _clients:
        _clients[p["name"]] = AsyncOpenAI(api_key=p["key"], base_url=p["base"], timeout=REQUEST_TIMEOUT, max_retries=0)
    return _clients[p["name"]]

def _lock(user_id: int) -> asyncio.Lock:
    if user_id not in user_locks: user_locks[user_id] = asyncio.Lock()
    return user_locks[user_id]

def _split(text: str, size: int = MAX_REPLY_CHARS) -> List[str]:
    if len(text) <= size: return [text]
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
        model=model, messages=messages, stream=True, temperature=0.2,
        max_tokens=provider.get("max_tokens", 3500),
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
            except: pass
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
                    if _status_code(e) not in (402, 429, 500, 502, 503, 504) and "timeout" not in str(e).lower(): break
                    await asyncio.sleep(min(1.5 * (2 ** attempt), 8))
    raise last_err or RuntimeError("Không provider nào trả lời được")

# ─────────────────────── ADMINISTRATIVE DIVISIONS & SKILLS ───────────────────────

DIV_DIR = os.path.join(DATA_DIR, "admin_divisions")
DIV_REPO = "kamikazechaser/administrative-divisions-db"

def _sync_divisions(force: bool = False) -> int:
    os.makedirs(DIV_DIR, exist_ok=True)
    if not force and any(f.endswith(".json") for f in os.listdir(DIV_DIR)):
        return 0
    try:
        tree = requests.get(f"https://api.github.com/repos/{DIV_REPO}/git/trees/master?recursive=1", timeout=20).json().get("tree", [])
        saved = 0
        for f in tree:
            p = f["path"]
            if f["type"] != "blob" or not p.startswith("api/") or not p.endswith(".json"): continue
            r = requests.get(f"https://raw.githubusercontent.com/{DIV_REPO}/master/{p}", timeout=20)
            if r.status_code == 200:
                with open(os.path.join(DIV_DIR, os.path.basename(p)), "wb") as fh: fh.write(r.content)
                saved += 1
        return saved
    except: return 0

def _load_division(code: str) -> Optional[list]:
    code = code.upper()
    if not re.fullmatch(r"[A-Z]{2}", code): return None
    path = os.path.join(DIV_DIR, f"{code}.json")
    if not os.path.isfile(path): return None
    with open(path, encoding="utf-8") as fh: return json.load(fh)

SKILL_DIR = os.path.join(DATA_DIR, "skills")
DEFAULT_SKILLS = ["watch-skill"]

def _sync_skill(name: str, force: bool = False) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", name): raise ValueError("Tên gói không hợp lệ")
    d = os.path.join(SKILL_DIR, name.lower())
    info_path = os.path.join(d, "info.json")
    if not force and os.path.isfile(info_path):
        with open(info_path, encoding="utf-8") as fh: return json.load(fh).get("summary", "")
    r = requests.get(f"https://pypi.org/pypi/{name}/json", timeout=20)
    if r.status_code != 200: raise RuntimeError(f"PyPI trả về {r.status_code}")
    info = r.json()["info"]
    os.makedirs(d, exist_ok=True)
    meta = {k: info.get(k) for k in ("name", "version", "summary", "home_page", "project_urls", "requires_python", "provides_extra")}
    with open(info_path, "w", encoding="utf-8") as fh: json.dump(meta, fh, ensure_ascii=False, indent=2)
    with open(os.path.join(d, "README.md"), "w", encoding="utf-8") as fh: fh.write(info.get("description") or "")
    return meta["summary"] or ""

def _skills_prompt() -> str:
    if not os.path.isdir(SKILL_DIR): return ""
    lines = []
    for n in sorted(os.listdir(SKILL_DIR)):
        p = os.path.join(SKILL_DIR, n, "info.json")
        if os.path.isfile(p):
            try:
                with open(p, encoding="utf-8") as fh:
                    m = json.load(fh)
                lines.append(f"- {m.get('name')} {m.get('version')}: {m.get('summary')}")
            except: pass
    if not lines: return ""
    return "\nSKILL ĐÃ HỌC:\n" + "\n".join(lines)

# ─────────────────────────── HANDLERS ───────────────────────────

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        f"Xin chào <b>{update.effective_user.first_name}</b>! 👋\n"
        f"Tao đã kết nối Server File System và Database.\n"
        f"Gõ /skills để chọn vũ khí.\n"
        f"Gửi file IPA để tao lưu và phân tích trực tiếp!",
        parse_mode="HTML",
    )

async def cmd_skills(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    keyboard = [
        [InlineKeyboardButton("🪝 Viết Frida Script (Hook/Bypass)", callback_data="skill_frida")],
        [InlineKeyboardButton("⚙️ Viết Theos Tweak (.dylib)", callback_data="skill_theos")],
        [InlineKeyboardButton("🔧 Dùng LIEF Patch Binary", callback_data="skill_lief")],
        [InlineKeyboardButton("🛡️ Bypass Anti-Cheat / Jailbreak", callback_data="skill_exploit")],
        [InlineKeyboardButton("❌ Tắt Kỹ Năng (Chat Thường)", callback_data="skill_none")]
    ]
    await update.message.reply_text(
        "🔫 <b>CHỌN KỸ NĂNG CHO BOT:</b>\nSau khi chọn, hãy gửi file/yêu cầu, bot sẽ dùng kỹ năng đó để xử lý.",
        reply_markup=InlineKeyboardMarkup(keyboard),
        parse_mode="HTML"
    )

async def skill_button(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    user_id = update.effective_user.id
    data = query.data
    
    if data == "skill_none":
        user_skills.pop(user_id, None)
        await query.edit_message_text("✅ Đã tắt kỹ năng đặc biệt.")
        return
        
    skill_name = data.replace("skill_", "")
    user_skills[user_id] = skill_name
    await query.edit_message_text(f"✅ Đã nạp kỹ năng: <b>{skill_name.upper()}</b>.\nHãy gửi yêu cầu hoặc file IPA của mày!", parse_mode="HTML")


async def reset(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    clear_history_db(update.effective_user.id)
    user_skills.pop(update.effective_user.id, None)
    await update.message.reply_text("🗑️ Đã xoá sạch lịch sử và kỹ năng. Bắt đầu lại!")

# FIX: LƯU NGỮ CẢNH FILE VÀO DATABASE ĐỂ AI BIẾT
async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    doc = msg.document
    if not doc: return

    name = doc.file_name or "file"
    user_id = update.effective_user.id

    if not name.endswith((".ipa", ".apk", ".zip", ".dylib", ".m", ".mm", ".swift")):
        await msg.reply_text("⚠️ Chỉ hỗ trợ file .ipa, .apk, .zip, .dylib, hoặc code iOS.")
        return

    msg_wait = await msg.reply_text(f"⏳ Đang tải file `{name}` lên server...")
    
    try:
        f = await context.bot.get_file(doc.file_id)
        if f.file_size > MAX_TG_DOWNLOAD:
            await msg_wait.edit_text("❌ File quá lớn (giới hạn 30MB).")
            return
            
        filepath = os.path.join(UPLOAD_DIR, name)
        
        buf = io.BytesIO()
        await f.download_to_memory(buf)
        with open(filepath, "wb") as file_out:
            file_out.write(buf.getvalue())
            
        # LƯU VÀO DB ĐỂ LẦN SAU AI CÒN NHỚ
        save_message(user_id, "user", f"[Hệ thống] Vừa tải file lên server: {filepath}")
        save_message(user_id, "assistant", f"Đã nhận file {name} tại {filepath}. Mày muốn tao xử lý gì?")
            
        await msg_wait.edit_text(
            f"✅ Đã nhận file: <code>{name}</code>\n"
            f"Lưu tại: <code>{filepath}</code>\n\n"
            f"Chat trực tiếp để phân tích, hoặc dùng `/run unzip {filepath} -d /data/extract`.",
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
        if not out: out = "✅ Lệnh chạy xong."
        chunks = _split(out)
        await msg.edit_text(f"**[OUTPUT]**\n```\n{chunks[0]}\n```", parse_mode="Markdown")
        
        # Lưu lệnh vào DB để AI biết
        save_message(update.effective_user.id, "user", f"[Hệ thống] Chạy lệnh: {cmd}")
        save_message(update.effective_user.id, "assistant", f"Kết quả lệnh: {out[:500]}")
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
            active_skill = user_skills.get(user_id, None)
            final_prompt = BASE_SYSTEM_PROMPT
            if active_skill and active_skill in SKILL_PROMPTS:
                final_prompt += SKILL_PROMPTS[active_skill]
            final_prompt += _skills_prompt()

            history = get_history(user_id, MAX_HISTORY)
            history.append({"role": "user", "content": caption})
            
            messages = [{"role": "system", "content": final_prompt}] + history
            
            pname, mname, reply = await call_with_fallback(messages, placeholder)
            
            save_message(user_id, "user", caption)
            save_message(user_id, "assistant", reply)

            chunks = _split(reply)
            try:
                await placeholder.edit_text(chunks[0], parse_mode="Markdown")
            except:
                await placeholder.edit_text(chunks[0])
                
            for c in chunks[1:]:
                try: await msg.reply_text(c, parse_mode="Markdown")
                except: await msg.reply_text(c)
                    
        except Exception as e:
            await placeholder.edit_text(f"⚠️ Lỗi: {e}")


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
            if n: log.info("Đã lưu %d file đơn vị hành chính", n)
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
        .post_init(_post_init)
        .build()
    )
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("skills", cmd_skills))
    app.add_handler(CommandHandler("learn_divisions", learn_divisions))
    app.add_handler(CommandHandler("div", divisions))
    app.add_handler(CommandHandler("learn_skill", learn_skill))
    app.add_handler(CommandHandler("skill", show_skill))
    app.add_handler(CommandHandler("reset", reset))
    app.add_handler(CommandHandler("run", cmd_run))
    app.add_handler(CallbackQueryHandler(skill_button, pattern="^skill_"))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))
    
    log.info("Bot Nghiaxz Dev Multi-Skill đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)

if __name__ == "__main__":
    main()