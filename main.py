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
        "max_tokens": 2500,
    },
    {
        "name": "gemini",
        "base": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "key": GEMINI_KEY,
        "text": ["gemini-flash-latest"],
        "vision": ["gemini-flash-latest"],
        "max_tokens": 3000,
    },
]

PROVIDERS = [p for p in PROVIDERS if p.get("key")]

MAX_TG_DOWNLOAD = 30 * 1024 * 1024
MAX_HISTORY = 20
MAX_REPLY_CHARS = 3800
REQUEST_TIMEOUT = 60.0

SYSTEM_PROMPT = (
    "Mày là Chuyên gia Reverse Engineering (RE) iOS. "
    "Nhiệm vụ của mày là hỗ trợ Nghiaxz Dev. "
    "Hãy phân tích các file và tìm ra key, api, token bị giấu."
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
        model=model, messages=messages, stream=True, temperature=0.2,
        max_tokens=provider.get("max_tokens", 1400),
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


# ─────────────────────────── XỬ LÝ IPA & DEEP SCAN ───────────────────────────

def _extract_ipa(filepath: str):
    extract_dir = filepath.replace(".ipa", "_extract")
    if os.path.exists(extract_dir): shutil.rmtree(extract_dir)
    os.makedirs(extract_dir, exist_ok=True)
    
    try:
        with zipfile.ZipFile(filepath, 'r') as zip_ref:
            zip_ref.extractall(extract_dir)
    except Exception as e:
        return None, f"❌ Lỗi giải nén: {e}"
        
    app_dir = None
    for root, dirs, files in os.walk(os.path.join(extract_dir, "Payload")):
        for d in dirs:
            if d.endswith(".app"):
                app_dir = os.path.join(root, d)
                break
        if app_dir: break
        
    if not app_dir: return None, "❌ Không tìm thấy thư mục Payload/AppName.app"
    return extract_dir, app_dir


async def _deep_scan_for_keys_live(extract_dir: str, status_msg) -> str:
    results = []
    keywords = re.compile(r'(?i)(api[_-]?key|token|secret|license|passwd|password|auth|bearer|jwt)')
    url_pattern = re.compile(r'(https?://[^\s]+)')
    
    all_files = []
    for root, dirs, files in os.walk(extract_dir):
        for file in files:
            all_files.append(os.path.join(root, file))
            
    total_files = len(all_files)
    last_edit_time = time.monotonic()
    
    for i, filepath in enumerate(all_files):
        rel_path = os.path.relpath(filepath, extract_dir)
        
        now = time.monotonic()
        if now - last_edit_time > 1.5 or i == total_files - 1:
            last_edit_time = now
            progress_text = f"🕵️‍♂️ Đang quét ({i+1}/{total_files}):\n`{rel_path}`\n\n"
            if results:
                progress_text += f"🔑 Đã tìm thấy {len(results)} file chứa key!"
            try:
                await status_msg.edit_text(progress_text) # Bỏ parse_mode để tránh lỗi
            except Exception:
                pass
        
        if os.path.getsize(filepath) > 15 * 1024 * 1024:
            continue
            
        try:
            with open(filepath, 'rb') as f:
                content = f.read()
                
            strings_found = re.findall(rb'[ -~]{5,}', content)
            
            matched_strings = set()
            for s_bytes in strings_found:
                s = s_bytes.decode('ascii', errors='ignore')
                
                # LỌC BỎ RÁC SWIFT/OBJC
                if s.startswith("_$s") or s.startswith("$s") or len(s) > 100:
                    continue
                    
                if keywords.search(s) or (url_pattern.search(s) and len(s) < 200):
                    if not any(ign in s for ign in ["NSBundle", "CFBundle", "com.apple", "UIApplication", "com.nghiaxz"]):
                        matched_strings.add(s)
                        
            if matched_strings:
                # CHỈ IN RA TÊN FILE, KHÔNG IN CHUỖI RÁC
                results.append(f"📄 {rel_path}")
                    
        except Exception:
            pass
            
        await asyncio.sleep(0.01)
            
    if not results:
        return "❌ Không tìm thấy file nào chứa Key, Token hay URL đáng ngờ."
        
    return "🔍 **CÁC FILE CHỨA KEY/API TIỀM NĂNG:**\n\n" + "\n".join(results)


def _find_binary(app_dir: str) -> str:
    app_name = os.path.basename(app_dir).replace(".app", "")
    binary_path = os.path.join(app_dir, app_name)
    if os.path.exists(binary_path) and os.path.isfile(binary_path):
        return binary_path
        
    for f in os.listdir(app_dir):
        fp = os.path.join(app_dir, f)
        if os.path.isfile(fp):
            try:
                with open(fp, "rb") as check_f:
                    magic = check_f.read(4)
                    if magic in [b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe']:
                        return fp
            except Exception:
                pass
    return None

def _repack_ipa(extract_dir: str, out_path: str):
    try:
        with zipfile.ZipFile(out_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for root, dirs, files in os.walk(extract_dir):
                for file in files:
                    file_path = os.path.join(root, file)
                    arcname = os.path.relpath(file_path, extract_dir)
                    zipf.write(file_path, arcname)
        return True
    except Exception:
        return False


def _auto_patch_and_repack(filepath: str) -> Tuple[str, str]:
    extract_dir, app_dir = _extract_ipa(filepath)
    if not extract_dir: return app_dir, ""
    
    binary_path = _find_binary(app_dir)
    if not binary_path:
        return "❌ Đã giải nén nhưng không tìm thấy file thực thi.", ""

    msg_log = f"✅ Đã tìm thấy Binary: `{os.path.basename(binary_path)}`\n\n"
    try:
        binary = lief.parse(binary_path)
        if binary is None:
            return msg_log + "❌ Không parse được binary (Mã hóa FairPlay).", ""

        patched_count = 0
        keywords = ["isvip", "ispremium", "checklicense", "checkreceipt", "isvalid", "ispro", "verify", "auth"]
        
        for func in binary.functions:
            if any(k in func.name.lower() for k in keywords):
                try:
                    if len(func.instructions) > 0:
                        inst = func.instructions[0]
                        if inst.address:
                            bytes_to_write = b'\x20\x00\x80\x52\xC0\x03\x5F\xD6'
                            binary.patch_address(inst.address, list(bytes_to_write))
                            patched_count += 1
                            msg_log += f"🔧 Đã patch hàm: {func.name}\n"
                except Exception:
                    pass
        
        if patched_count > 0:
            binary.write(binary_path)
            msg_log += f"\n✅ Đã patch thành công {patched_count} hàm."
        else:
            msg_log += "\n⚠️ Không tìm thấy hàm check bản quyền nào."

    except Exception as e:
        msg_log += f"\n⚠️ Lỗi patch: {e}"

    out_name = os.path.basename(filepath).replace(".ipa", "_patched.ipa")
    out_path = os.path.join("uploads", out_name)
    
    msg_log += "\n📦 Đang đóng gói lại IPA..."
    if _repack_ipa(extract_dir, out_path):
        msg_log += f"\n✅ Đã nén xong: {out_name}"
        return msg_log, out_path
    else:
        return msg_log + "\n❌ Lỗi đóng gói.", ""


# ─────────────────────────── HANDLERS ───────────────────────────

async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    doc = msg.document
    if not doc: return

    name = doc.file_name or "file"
    user_id = update.effective_user.id

    if not name.endswith((".ipa", ".apk", ".zip", ".dylib")):
        await msg.reply_text("⚠️ Chỉ hỗ trợ file .ipa, .apk, .zip, .dylib.")
        return

    msg_wait = await msg.reply_text(f"⏳ Đang tải file `{name}` lên server...")
    
    try:
        f = await context.bot.get_file(doc.file_id)
        if f.file_size > MAX_TG_DOWNLOAD:
            await msg_wait.edit_text("❌ File quá lớn (giới hạn 30MB).")
            return
            
        os.makedirs("uploads", exist_ok=True)
        filepath = os.path.join("uploads", name)
        
        buf = io.BytesIO()
        await f.download_to_memory(buf)
        with open(filepath, "wb") as file_out:
            file_out.write(buf.getvalue())
            
        user_files[user_id] = filepath
        
        keyboard = [
            [
                InlineKeyboardButton("🔍 Quét Sâu Tìm Key", callback_data="action_deep_scan"),
                InlineKeyboardButton("🔓 Auto Patch", callback_data="action_patch")
            ],
            [
                InlineKeyboardButton("❌ Hủy", callback_data="action_cancel")
            ]
        ]
        reply_markup = InlineKeyboardMarkup(keyboard)
        
        await msg_wait.edit_text(
            f"✅ Đã nhận file: <code>{name}</code>\n"
            f"Dung lượng: {len(buf.getvalue()) / 1024 / 1024:.2f} MB\n\n"
            f"Mày muốn làm gì?",
            reply_markup=reply_markup,
            parse_mode="HTML"
        )
        
    except Exception as e:
        await msg_wait.edit_text(f"❌ Lỗi tải file: {e}")


async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    
    user_id = update.effective_user.id
    action = query.data
    filepath = user_files.get(user_id)
    
    if not filepath or not os.path.exists(filepath):
        await query.edit_message_text("❌ File đã bị xóa. Hãy gửi lại IPA.")
        return
        
    if action == "action_cancel":
        os.remove(filepath)
        del user_files[user_id]
        await query.edit_message_text("🗑️ Đã hủy.")
        return
        
    elif action == "action_deep_scan":
        await query.edit_message_text("🕵️‍♂️ Đang giải nén file IPA ra để quét...")
        try:
            extract_dir, app_dir = await asyncio.to_thread(_extract_ipa, filepath)
            if not extract_dir:
                await query.message.reply_text(app_dir)
                return
                
            scan_result = await _deep_scan_for_keys_live(extract_dir, query.message)
            
            if "CÁC FILE CHỨA" in scan_result:
                chunks = _split(scan_result)
                # Bỏ parse_mode="Markdown" để không bị lỗi entity
                await query.message.reply_text(chunks[0]) 
                for c in chunks[1:]:
                    await context.bot.send_message(update.effective_chat.id, c)
            else:
                await query.message.reply_text(scan_result)
                
        except Exception as e:
            await query.message.reply_text(f"❌ Lỗi quét: {e}")

    elif action == "action_patch":
        await query.edit_message_text("⚙️ Đang tự động bẻ khóa (Patch)...")
        try:
            msg_log, out_path = await asyncio.to_thread(_auto_patch_and_repack, filepath)
            if not out_path or not os.path.exists(out_path):
                await query.message.reply_text(msg_log[:4000])
                return
            await query.edit_message_text(f"{msg_log[:3500]}\n\n📤 Đang gửi file...")
            with open(out_path, 'rb') as f:
                await context.bot.send_document(
                    chat_id=update.effective_chat.id,
                    document=f,
                    filename=os.path.basename(out_path),
                    caption="File IPA đã Patch."
                )
        except Exception as e:
            await query.message.reply_text(f"❌ Lỗi Patch: {e}")


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        f"Xin chào <b>{update.effective_user.first_name}</b>! 👋\n"
        f"Gửi file .ipa lên để tao mổ xẻ, quét key real-time, hoặc patch.",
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
            # Kiểm tra link github
            urls = re.findall(r'(https?://github\.com/[^\s]+)', caption)
            if urls:
                await placeholder.edit_text("🌐 Phát hiện link GitHub, đang tải source code...")
                for url in urls:
                    # Gọi hàm cào github (nếu có trong code của mày)
                    pass

            messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": caption}]
            pname, mname, reply = await call_with_fallback(messages, placeholder)
            chunks = _split(reply)
            try:
                await placeholder.edit_text(chunks[0], parse_mode="Markdown")
            except Exception:
                await placeholder.edit_text(chunks[0])
        except Exception as e:
            await placeholder.edit_text(f"⚠️ Lỗi: {e}")


def main() -> None:
    if not BOT_TOKEN: raise SystemExit("Thiếu BOT_TOKEN")
    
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
    
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(CallbackQueryHandler(button_handler))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))
    
    log.info("Bot Nghiaxz Dev Deep Scanner đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)

if __name__ == "__main__":
    main()