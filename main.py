# mani.py — Bot trợ lý code (tool / RE / mod / crack key)
# Nhận: text, ảnh, video, file code/txt
# Trả lời: stream (sửa tin nhắn dần) + retry 429 + fallback model
#
# Chạy:
#   export BOT_TOKEN="..."
#   export AI_KEY="..."
#   python mani.py
#
# Biến môi trường tuỳ chọn:
#   AI_URL        (mặc định https://api.orcarouter.ai/v1)
#   MODEL_CHAIN   danh sách model text, cách nhau dấu phẩy
#   VISION_CHAIN  danh sách model xem được ảnh, cách nhau dấu phẩy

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
from typing import List, Optional, Tuple

from openai import AsyncOpenAI
from telegram import Update
from telegram.constants import ChatAction
from telegram.ext import (
    Application,
    CommandHandler,
    MessageHandler,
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
AI_KEY = os.getenv("AI_KEY", "")
AI_URL = os.getenv("AI_URL", "https://api.orcarouter.ai/v1")

def _chain(env_name: str, default: List[str]) -> List[str]:
    raw = os.getenv(env_name, "")
    items = [x.strip() for x in raw.split(",") if x.strip()]
    return items or default

# Model text: [0] là model chính, các model sau là fallback khi 429 / lỗi
MODEL_CHAIN = _chain(
    "MODEL_CHAIN",
    [
        "deepseek/deepseek-v4-flash-free",
        "deepseek/deepseek-chat",
    ],
)

# Model xem ảnh: phải là model có vision. Sửa theo model OrcaRouter m đang có.
VISION_CHAIN = _chain(
    "VISION_CHAIN",
    [
        "qwen/qwen3-vl-8b-instruct",
        "qwen/qwen2.5-vl-7b-instruct",
        "gpt-4o-mini",
    ],
)

# Giới hạn tải file của Telegram Bot API: 20MB
MAX_TG_DOWNLOAD = 20 * 1024 * 1024
MAX_TEXT_FILE = 60_000          # ký tự tối đa khi đọc file code
MAX_HISTORY = 8                 # số lượt giữ trong bộ nhớ (giảm = nhanh hơn, đỡ token)
MAX_REPLY_CHARS = 3800          # Telegram giới hạn 4096, chừa biên
REQUEST_TIMEOUT = 45.0

SYSTEM_PROMPT = (
    "Mày là trợ lý code của Nghiaxz Dev, chuyên đúng một mảng: "
    "viết và sửa tool/code, reverse engineering, đọc binary (Mach-O, dylib, framework, DEX, "
    "UnityFramework, global-metadata.dat), phân tích cơ chế license/key, patch & mod app/game, "
    "hook runtime, crack/bypass kiểm tra bản quyền trên thiết bị mình sở hữu, build & đóng gói lại "
    "IPA/APK, sửa lỗi build, crash, ký và cài đặt. "
    "Trả lời ngắn, thực dụng, xưng mày tao, nói chuyện thoải mái. "
    "Khi đưa code thì đưa code chạy được, chỉ rõ chỗ cần thay, đừng giải thích dài dòng. "
    "Ngoài mảng này thì nói thẳng là không phải việc của mày rồi kéo lại đúng việc."
)

ai_client = AsyncOpenAI(
    api_key=AI_KEY,
    base_url=AI_URL,
    timeout=REQUEST_TIMEOUT,
    max_retries=0,  # tự retry bên dưới, để openai retry thì bị nhân đôi thời gian
)

user_histories: dict = {}
user_locks: dict = {}
active_model = {"text": MODEL_CHAIN[0], "vision": VISION_CHAIN[0]}


# ─────────────────────────── TIỆN ÍCH ───────────────────────────


def _lock(user_id: int) -> asyncio.Lock:
    if user_id not in user_locks:
        user_locks[user_id] = asyncio.Lock()
    return user_locks[user_id]


def _split(text: str, size: int = MAX_REPLY_CHARS) -> List[str]:
    """Chia tin nhắn dài thành nhiều phần, ưu tiên cắt ở xuống dòng."""
    if len(text) <= size:
        return [text]
    parts, buf = [], ""
    for line in text.split("\n"):
        if len(buf) + len(line) + 1 > size:
            if buf:
                parts.append(buf)
            while len(line) > size:
                parts.append(line[:size])
                line = line[size:]
            buf = line
        else:
            buf = f"{buf}\n{line}" if buf else line
    if buf:
        parts.append(buf)
    return parts


def _to_data_url(data: bytes, mime: str) -> str:
    return f"data:{mime};base64,{base64.b64encode(data).decode()}"


async def _tg_download(context: ContextTypes.DEFAULT_TYPE, file_id: str) -> Optional[bytes]:
    """Tải file từ Telegram về RAM. Trả None nếu quá 20MB."""
    try:
        f = await context.bot.get_file(file_id)
        if f.file_size and f.file_size > MAX_TG_DOWNLOAD:
            return None
        buf = io.BytesIO()
        await f.download_to_memory(buf)
        return buf.getvalue()
    except Exception as e:
        log.warning("download fail: %s", e)
        return None


def _extract_video_frames(data: bytes, count: int = 3) -> List[bytes]:
    """Cắt vài khung hình từ video bằng ffmpeg. Không có ffmpeg thì trả rỗng."""
    if not shutil.which("ffmpeg"):
        return []
    tmpdir = tempfile.mkdtemp(prefix="fr_")
    try:
        src = os.path.join(tmpdir, "in.bin")
        with open(src, "wb") as fh:
            fh.write(data)
        out_pat = os.path.join(tmpdir, "f_%02d.jpg")
        cmd = [
            "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
            "-i", src,
            "-vf", "fps=1/3,scale=720:-2",
            "-frames:v", str(count),
            "-q:v", "4",
            out_pat,
        ]
        subprocess.run(cmd, timeout=45, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        frames = []
        for name in sorted(os.listdir(tmpdir)):
            if name.startswith("f_") and name.endswith(".jpg"):
                with open(os.path.join(tmpdir, name), "rb") as fh:
                    frames.append(fh.read())
        return frames
    except Exception as e:
        log.warning("ffmpeg fail: %s", e)
        return []
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _read_text_file(name: str, data: bytes) -> Optional[str]:
    """Đọc file code/text thành chuỗi."""
    lname = (name or "").lower()
    ok_ext = (".py", ".js", ".ts", ".m", ".mm", ".swift", ".c", ".cpp", ".h", ".hpp",
              ".java", ".kt", ".sh", ".json", ".txt", ".md", ".log", ".yaml", ".yml",
              ".xml", ".plist", ".gradle", ".lua", ".cs", ".php", ".rb", ".go", ".rs")
    if not lname.endswith(ok_ext):
        return None
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return None
    if len(text) > MAX_TEXT_FILE:
        text = text[:MAX_TEXT_FILE] + "\n...[cắt bớt vì file dài]..."
    return text


async def _typing_loop(context: ContextTypes.DEFAULT_TYPE, chat_id: int, stop: asyncio.Event):
    """Giữ trạng thái 'đang gõ' liên tục cho tới khi có kết quả."""
    while not stop.is_set():
        try:
            await context.bot.send_chat_action(chat_id=chat_id, action=ChatAction.TYPING)
        except Exception:
            pass
        try:
            await asyncio.wait_for(stop.wait(), timeout=4.5)
        except asyncio.TimeoutError:
            continue


# ─────────────────────────── GỌI MODEL ───────────────────────────


def _status_code(err: Exception) -> Optional[int]:
    for attr in ("status_code", "code"):
        v = getattr(err, attr, None)
        if isinstance(v, int):
            return v
    return None


async def _stream_once(model: str, messages: list, placeholder) -> str:
    """Gọi 1 model, stream và cập nhật dần vào tin nhắn. Trả full text."""
    buf = ""
    last_edit = 0.0
    stream = await ai_client.chat.completions.create(
        model=model,
        messages=messages,
        stream=True,
        temperature=0.6,
        max_tokens=1400,
    )
    async for chunk in stream:
        if not getattr(chunk, "choices", None):
            continue
        delta = chunk.choices[0].delta
        piece = getattr(delta, "content", None)
        if not piece:
            continue
        buf += piece
        now = time.monotonic()
        # Telegram giới hạn ~1 lần sửa/giây → sửa mỗi 1.1s cho an toàn
        if now - last_edit > 1.1 and len(buf) > 8:
            last_edit = now
            try:
                await placeholder.edit_text(buf[:MAX_REPLY_CHARS] + " ▌")
            except Exception:
                pass
    return buf.strip()


async def call_with_fallback(
    messages: list,
    models: List[str],
    placeholder,
) -> Tuple[str, str]:
    """
    Thử lần lượt từng model, mỗi model retry 429 với backoff.
    Trả về (model_đã_dùng, nội_dung).
    """
    last_err = None
    for model in models:
        for attempt in range(3):
            try:
                text = await _stream_once(model, messages, placeholder)
                if text:
                    return model, text
                last_err = RuntimeError("model trả về rỗng")
            except Exception as e:
                last_err = e
                code = _status_code(e)
                msg = str(e).lower()
                # 429 / 5xx / timeout → chờ rồi thử lại
                retryable = code in (429, 500, 502, 503, 504) or "timeout" in msg or "overload" in msg
                if not retryable:
                    log.warning("model %s lỗi không retry: %s", model, e)
                    break
                wait = min(1.5 * (2 ** attempt) + random.uniform(0, 0.8), 12)
                log.info("model %s mã %s → chờ %.1fs (lần %s)", model, code, wait, attempt + 1)
                try:
                    await placeholder.edit_text(
                        f"⏳ Model đang quá tải, thử lại sau {wait:.0f}s..."
                        if attempt == 0 else
                        f"⏳ Vẫn nghẽn, đang đổi model khác... ({attempt + 1}/3)"
                    )
                except Exception:
                    pass
                await asyncio.sleep(wait)
    raise last_err or RuntimeError("Không model nào trả lời được")


# ─────────────────────────── LẤY NỘI DUNG TỪ UPDATE ───────────────────────────


async def build_user_content(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    caption: str,
) -> Tuple[list, bool, str]:
    """
    Trả về (content_parts, cần_vision, ghi_chú_để_lưu_history).
    content_parts theo format OpenAI.
    """
    msg = update.message
    parts: list = []
    need_vision = False
    note = caption

    # ── Ảnh (nén sẵn của Telegram) ──
    if msg.photo:
        data = await _tg_download(context, msg.photo[-1].file_id)
        if data:
            parts.append({"type": "image_url",
                          "image_url": {"url": _to_data_url(data, "image/jpeg")}})
            need_vision = True
            note = (caption + "\n[gửi 1 ảnh]").strip()
        else:
            parts.append({"type": "text",
                          "text": "[Người dùng gửi 1 ảnh nhưng tải thất bại hoặc quá 20MB]"})
            note = (caption + "\n[ảnh tải lỗi]").strip()

    # ── Video ──
    elif msg.video or msg.video_note or msg.animation:
        media = msg.video or msg.video_note or msg.animation
        data = await _tg_download(context, media.file_id)
        if data:
            frames = await asyncio.get_running_loop().run_in_executor(
                None, _extract_video_frames, data, 3
            )
            dur = getattr(media, "duration", None)
            if frames:
                for fr in frames:
                    parts.append({"type": "image_url",
                                  "image_url": {"url": _to_data_url(fr, "image/jpeg")}})
                need_vision = True
                note = (caption + f"\n[gửi 1 video {dur or '?'}s, đây là {len(frames)} khung hình trích ra]").strip()
            else:
                parts.append({"type": "text",
                              "text": f"[Người dùng gửi 1 video dài {dur or '?'}s nhưng không trích được khung hình]"})
                note = (caption + "\n[video, không trích được frame]").strip()
        else:
            parts.append({"type": "text", "text": "[Người dùng gửi 1 video nhưng quá 20MB, không tải được]"})
            note = (caption + "\n[video quá 20MB]").strip()

    # ── File / document ──
    elif msg.document:
        doc = msg.document
        mime = (doc.mime_type or "").lower()
        name = doc.file_name or "file"
        data = await _tg_download(context, doc.file_id)
        if data and mime.startswith("image/"):
            parts.append({"type": "image_url",
                          "image_url": {"url": _to_data_url(data, mime)}})
            need_vision = True
            note = (caption + f"\n[gửi ảnh dạng file: {name}]").strip()
        elif data:
            text = _read_text_file(name, data)
            if text:
                parts.append({"type": "text", "text": f"```{name}\n{text}\n```"})
                note = (caption + f"\n[gửi file: {name}, {len(data)} bytes]").strip()
            else:
                parts.append({"type": "text",
                              "text": f"[Người dùng gửi file '{name}' ({len(data)} bytes). "
                                      f"Loại này không đọc trực tiếp được, hãy hỏi họ muốn xử lý gì.]"})
                note = (caption + f"\n[file: {name}]").strip()
        else:
            parts.append({"type": "text",
                          "text": f"[Người dùng gửi file '{name}' nhưng quá 20MB, không tải được]"})
            note = (caption + f"\n[file quá 20MB: {name}]").strip()

    # ── Sticker ──
    elif msg.sticker:
        data = await _tg_download(context, msg.sticker.file_id)
        if data:
            mime = "image/webp" if not msg.sticker.is_animated else "application/x-tgsticker"
            parts.append({"type": "image_url",
                          "image_url": {"url": _to_data_url(data, mime)}})
            need_vision = True
        note = (caption + "\n[gửi 1 sticker]").strip()

    # ── Chỉ text ──
    else:
        parts.append({"type": "text", "text": caption or ""})
        return parts, False, caption or ""

    # Ảnh/video thường đi kèm caption; thêm text chỉ dẫn
    if caption:
        parts.insert(0, {"type": "text", "text": caption})
    else:
        parts.insert(0, {"type": "text", "text": "Xem cái này giúp tao, nói tao thấy gì và sửa/hướng dẫn thế nào."})

    return parts, need_vision, note


# ─────────────────────────── HANDLER ───────────────────────────


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    user_histories[user.id] = []
    await update.message.reply_text(
        f"Xin chào <b>{user.first_name}</b>! 👋\n"
        f"Đây là trợ lý code của <b>Nghiaxz Dev</b>.\n\n"
        f"Gửi được: chữ, ảnh chụp màn hình, video, file code (.py .m .swift .txt...)\n"
        f"Chuyên: tool / RE binary / mod / crack key / sửa lỗi build\n\n"
        f"/reset — xoá trí nhớ hội thoại\n"
        f"/model — xem model đang dùng",
        parse_mode="HTML",
    )


async def reset(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_histories[update.effective_user.id] = []
    await update.message.reply_text("Đã xoá trí nhớ. Bắt đầu lại từ đầu 👌")


async def show_model(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "Model chữ: " + ", ".join(MODEL_CHAIN) +
        "\nModel ảnh: " + ", ".join(VISION_CHAIN) +
        "\nĐổi bằng biến môi trường MODEL_CHAIN / VISION_CHAIN (cách nhau dấu phẩy)."
    )


async def chat_ai(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg:
        return

    user_id = update.effective_user.id
    caption = (msg.text or msg.caption or "").strip()

    async with _lock(user_id):
        stop = asyncio.Event()
        typing_task = asyncio.create_task(_typing_loop(context, msg.chat_id, stop))

        placeholder = None
        try:
            content_parts, need_vision, note = await build_user_content(update, context, caption)

            history = user_histories.setdefault(user_id, [])
            history.append({"role": "user", "content": note})
            history = history[-MAX_HISTORY:]

            messages = [{"role": "system", "content": SYSTEM_PROMPT}]
            # history cũ chỉ là text (không nhét lại ảnh → nhẹ và nhanh)
            for h in history[:-1]:
                messages.append({"role": h["role"], "content": h["content"]})
            # lượt hiện tại có thể kèm ảnh
            if need_vision:
                messages.append({"role": "user", "content": content_parts})
            else:
                messages.append({"role": "user", "content": note})

            models = VISION_CHAIN if need_vision else MODEL_CHAIN

            placeholder = await msg.reply_text("▌")
            model_used, reply = await call_with_fallback(messages, models, placeholder)

            if need_vision:
                active_model["vision"] = model_used
            else:
                active_model["text"] = model_used

            history.append({"role": "assistant", "content": reply})
            user_histories[user_id] = history[-MAX_HISTORY:]

            chunks = _split(reply)
            try:
                await placeholder.edit_text(chunks[0])
            except Exception:
                await msg.reply_text(chunks[0])
            for c in chunks[1:]:
                await msg.reply_text(c)

        except Exception as e:
            log.exception("chat_ai lỗi")
            code = _status_code(e)
            if code == 429:
                text = ("⚠️ Model free đang nghẽn (429) và đã thử hết fallback.\n"
                        "Thử lại sau ít phút, hoặc thêm model khác vào MODEL_CHAIN, "
                        "hoặc nạp credit bên OrcaRouter.")
            elif "vision" in str(e).lower() or "image" in str(e).lower():
                text = ("⚠️ Model trong VISION_CHAIN không xem được ảnh.\n"
                        "Đổi VISION_CHAIN sang model có vision (qwen-vl / gpt-4o-mini / gemini...).")
            else:
                text = f"⚠️ Lỗi: {e}"
            try:
                if placeholder:
                    await placeholder.edit_text(text)
                else:
                    await msg.reply_text(text)
            except Exception:
                pass
        finally:
            stop.set()
            typing_task.cancel()


def main() -> None:
    if not BOT_TOKEN:
        raise SystemExit("Thiếu BOT_TOKEN")
    if not AI_KEY:
        raise SystemExit("Thiếu AI_KEY")

    app = (
        Application.builder()
        .token(BOT_TOKEN)
        .connect_timeout(15)
        .read_timeout(40)
        .write_timeout(40)
        .pool_timeout(10)
        .build()
    )
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("reset", reset))
    app.add_handler(CommandHandler("model", show_model))
    app.add_handler(
        MessageHandler(
            (filters.TEXT | filters.PHOTO | filters.VIDEO | filters.VIDEO_NOTE |
             filters.ANIMATION | filters.Document.ALL | filters.Sticker.ALL)
            & ~filters.COMMAND,
            chat_ai,
        )
    )
    log.info("Bot Nghiaxz Dev đang chạy... model=%s", MODEL_CHAIN[0])
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()
