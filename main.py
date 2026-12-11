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
from typing import Any, Dict, List, Optional, Tuple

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

def _env_key(name: str, default: str) -> str:
    return os.getenv(name, "").strip() or default

# BẮT BUỘC LẤY TỪ RAILWAY VARIABLES
GROQ_KEY = _env_key("GROQ_KEY", "")
GEMINI_KEY = _env_key("GEMINI_KEY", "")
DEEPSEEK_KEY = _env_key("DEEPSEEK_KEY", "")
SAMBANOVA_KEY = _env_key("SAMBANOVA_KEY", "")

EXTRA_PROVIDERS: List[Dict[str, Any]] = []

PROVIDERS: List[Dict[str, Any]] = [
    {
        "name": "groq",
        "base": "https://api.groq.com/openai/v1",
        "key": GROQ_KEY,
        "text": ["qwen/qwen3.8-27b", "openai/gpt-oss-120b"],
        "vision": ["qwen/qwen3.8-27b"],   
        "max_tokens": 1400,
    },
    {
        "name": "gemini",
        "base": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "key": GEMINI_KEY,
        "text": ["gemini-flash-latest", "gemini-3.5-flash", "gemini-flash-lite-latest"],
        "vision": ["gemini-flash-latest", "gemini-3.5-flash", "gemini-flash-lite-latest"],
        "max_tokens": 2048,
    },
    {
        "name": "sambanova",
        "base": "https://api.sambanova.ai/v1",
        "key": SAMBANOVA_KEY,
        "text": ["gpt-oss-120b", "GLM-5.3", "MiniMax-M3.1-Flash"],
        "vision": [],  
        "max_tokens": 1400,
    },
    {
        "name": "deepseek",
        "base": "https://api.deepseek.com/v1",
        "key": DEEPSEEK_KEY,
        "text": ["deepseek-flash", "deepseek-v4-pro"],
        "vision": ["deepseek-flash"],  
        "max_tokens": 1600,
    },
] + EXTRA_PROVIDERS

PROVIDERS = [p for p in PROVIDERS if p.get("key")]

MAX_TG_DOWNLOAD = 20 * 1024 * 1024
MAX_TEXT_FILE = 60_000
MAX_HISTORY = 8
MAX_REPLY_CHARS = 3800
REQUEST_TIMEOUT = 45.0

SYSTEM_PROMPT = (
    "Mày là trợ lý code của Nghiaxz Dev, chuyên đúng một mảng: "
    "viết và sửa tool/code, reverse engineering, đọc binary (Mach-O, dylib, framework, DEX, "
    "UnityFramework, global-metadata.dat), phân tích cơ chế license/key, patch & mod app/game, "
    "hook runtime, crack/bypass kiểm tra bản quyền trên thiết bị mình sở hữu, build & đóng gói lại "
    "IPA/APK, sửa lỗi build, crash, ký và cài đặt. "
    "Người dùng hay gửi ảnh chụp màn hình (app báo lỗi, code, menu mod, log terminal, hex dump, "
    "thông báo iOS) và video quay màn hình: luôn đọc kỹ chữ/nội dung trong ảnh rồi trả lời đúng "
    "vấn đề trong ảnh, coi đó là phần chính của việc. "
    "Trả lời ngắn, thực dụng, xưng mày tao, nói chuyện thoải mái. "
    "Khi đưa code thì đưa code chạy được, chỉ rõ chỗ cần thay, đừng giải thích dài dòng. "
    "Ngoài mảng này thì nói thẳng là không phải việc của mày rồi kéo lại đúng việc."
)

_clients: Dict[str, AsyncOpenAI] = {}
user_histories: dict = {}
user_locks: dict = {}
last_used = {"provider": "-", "model": "-"}


def _client(p: Dict[str, Any]) -> AsyncOpenAI:
    if p["name"] not in _clients:
        _clients[p["name"]] = AsyncOpenAI(
            api_key=p["key"],
            base_url=p["base"],
            timeout=REQUEST_TIMEOUT,
            max_retries=0,
        )
    return _clients[p["name"]]


# ─────────────────────────── TIỆN ÍCH ───────────────────────────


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


def _extract_video_frames(data: bytes, max_frames: int = 12) -> List[bytes]:
    if not shutil.which("ffmpeg") or not shutil.which("ffprobe"):
        return []
    tmpdir = tempfile.mkdtemp(prefix="fr_")
    try:
        src = os.path.join(tmpdir, "in.bin")
        with open(src, "wb") as fh:
            fh.write(data)

        # Dùng ffprobe để lấy duration của video
        probe_cmd = ["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "default=noprint_wrappers=1:nokey=1", src]
        try:
            dur_str = subprocess.check_output(probe_cmd, timeout=10).decode().strip()
            duration = float(dur_str) if dur_str else 0.0
        except Exception:
            duration = 0.0

        # Tính toán FPS để trải đều max_frames trên toàn bộ video
        if duration > 0:
            fps_val = max_frames / duration
        else:
            fps_val = 1.0 # fallback nếu không đọc được duration

        out_pat = os.path.join(tmpdir, "f_%02d.jpg")
        cmd = [
            "ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
            "-i", src,
            "-vf", f"fps={fps_val},scale=720:-2",
            "-frames:v", str(max_frames),
            "-q:v", "4",
            out_pat,
        ]
        subprocess.run(cmd, timeout=60, check=False,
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


async def _stream_once(
    provider: Dict[str, Any],
    model: str,
    messages: list,
    placeholder,
) -> str:
    buf = ""
    last_edit = 0.0
    client = _client(provider)
    stream = await client.chat.completions.create(
        model=model,
        messages=messages,
        stream=True,
        temperature=0.6,
        max_tokens=provider.get("max_tokens", 1400),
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
        if now - last_edit > 1.1 and len(buf) > 8:
            last_edit = now
            try:
                await placeholder.edit_text(buf[:MAX_REPLY_CHARS] + " ▌")
            except Exception:
                pass
    return buf.strip()


def _build_plan(need_vision: bool) -> List[Tuple[Dict[str, Any], List[str]]]:
    """Danh sách (provider, models) theo thứ tự thử."""
    plan = []
    for p in PROVIDERS:
        models = p.get("vision") if need_vision else p.get("text")
        models = [m for m in (models or []) if m]
        if need_vision and not models:
            continue
        if models:
            plan.append((p, models))
    return plan


async def call_with_fallback(
    messages: list,
    need_vision: bool,
    placeholder,
) -> Tuple[str, str, str]:
    """
    Thử lần lượt: provider → model → 3 lần retry có backoff.
    Trả về (provider, model, nội_dung).
    """
    plan = _build_plan(need_vision)
    if not plan:
        raise RuntimeError("Không có provider nào phù hợp (ảnh cần provider có vision)")

    last_err = None
    total = sum(len(models) for _, models in plan)
    idx = 0

    for provider, models in plan:
        for model in models:
            idx += 1
            for attempt in range(3):
                try:
                    text = await _stream_once(provider, model, messages, placeholder)
                    if text:
                        return provider["name"], model, text
                    last_err = RuntimeError(f"{provider['name']}/{model} trả về rỗng")
                except Exception as e:
                    last_err = e
                    code = _status_code(e)
                    msg = str(e).lower()
                    retryable = (
                        code in (429, 500, 502, 503, 504)
                        or "timeout" in msg
                        or "overload" in msg
                        or "rate limit" in msg
                        or "unavailable" in msg
                    )
                    if not retryable:
                        log.warning("%s/%s lỗi (không retry): %s", provider["name"], model, e)
                        break
                    wait = min(1.5 * (2 ** attempt) + random.uniform(0, 0.8), 12)
                    log.info("%s/%s mã %s → chờ %.1fs (lần %s)",
                             provider["name"], model, code, wait, attempt + 1)
                    try:
                        await placeholder.edit_text(
                            f"⏳ {provider['name']} đang nghẽn, thử lại sau {wait:.0f}s... "
                            f"({idx}/{total})"
                            if attempt == 0 else
                            f"⏳ Vẫn nghẽn, đang đổi sang nguồn khác... ({idx}/{total})"
                        )
                    except Exception:
                        pass
                    await asyncio.sleep(wait)

    raise last_err or RuntimeError("Không provider nào trả lời được")


# ─────────────────────────── LẤY NỘI DUNG TỪ UPDATE ───────────────────────────


async def build_user_content(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    caption: str,
) -> Tuple[list, bool, str]:
    msg = update.message
    parts: list = []
    need_vision = False
    note = caption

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

    elif msg.video or msg.video_note or msg.animation:
        media = msg.video or msg.video_note or msg.animation
        data = await _tg_download(context, media.file_id)
        if data:
            # Tăng lên 12 frames cho video dài
            frames = await asyncio.get_running_loop().run_in_executor(
                None, _extract_video_frames, data, 12
            )
            dur = getattr(media, "duration", None)
            if frames:
                for fr in frames:
                    parts.append({"type": "image_url",
                                  "image_url": {"url": _to_data_url(fr, "image/jpeg")}})
                need_vision = True
                note = (caption + f"\n[gửi 1 video {dur or '?'}s, "
                                   f"đây là {len(frames)} khung hình trích ra từ đầu đến cuối]").strip()
            else:
                parts.append({"type": "text",
                              "text": f"[Người dùng gửi 1 video dài {dur or '?'}s "
                                      f"nhưng không trích được khung hình]"})
                note = (caption + "\n[video, không trích được frame]").strip()
        else:
            parts.append({"type": "text",
                          "text": "[Người dùng gửi 1 video nhưng quá 20MB, không tải được]"})
            note = (caption + "\n[video quá 20MB]").strip()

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

    elif msg.sticker:
        data = await _tg_download(context, msg.sticker.file_id)
        if data:
            mime = "image/webp" if not msg.sticker.is_animated else "application/x-tgsticker"
            parts.append({"type": "image_url",
                          "image_url": {"url": _to_data_url(data, mime)}})
            need_vision = True
        note = (caption + "\n[gửi 1 sticker]").strip()

    else:
        parts.append({"type": "text", "text": caption or ""})
        return parts, False, caption or ""

    if caption:
        parts.insert(0, {"type": "text", "text": caption})
    else:
        parts.insert(0, {"type": "text",
                         "text": "Xem cái này giúp tao, nói tao thấy gì và sửa/hướng dẫn thế nào."})

    return parts, need_vision, note


# ─────────────────────────── HANDLER ───────────────────────────


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    user_histories[user.id] = []
    names = ", ".join(p["name"] for p in PROVIDERS)
    await update.message.reply_text(
        f"Xin chào <b>{user.first_name}</b>! 👋\n"
        f"Đây là trợ lý code của <b>Nghiaxz Dev</b>.\n\n"
        f"Gửi được: chữ, ảnh chụp màn hình, video, file code (.py .m .swift .txt...)\n"
        f"Chuyên: tool / RE binary / mod / crack key / sửa lỗi build\n\n"
        f"Nguồn AI: {names} (tự đổi khi nghẽn)\n\n"
        f"/reset — xoá trí nhớ\n"
        f"/model — xem đang chạy nguồn nào\n"
        f"/test — test từng key xem cái nào sống\n"
        f"/models — liệt kê model từng nguồn",
        parse_mode="HTML",
    )


async def reset(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_histories[update.effective_user.id] = []
    await update.message.reply_text("Đã xoá trí nhớ. Bắt đầu lại từ đầu 👌")


async def show_model(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    lines = [f"Nguồn đang dùng: {last_used['provider']} / {last_used['model']}", ""]
    for p in PROVIDERS:
        lines.append(f"• {p['name']}: chữ = {', '.join(p['text']) or '-'}")
        if p.get("vision"):
            lines.append(f"          ảnh = {', '.join(p['vision'])}")
    await update.message.reply_text("\n".join(lines))


async def cmd_test(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = await update.message.reply_text("Đang test từng nguồn, đợi xíu...")
    lines: List[str] = []
    for p in PROVIDERS:
        models = []
        for m in (p["text"][:1] + p["vision"][:1]):
            if m and m not in models:
                models.append(m)
        for m in models:
            try:
                r = await asyncio.wait_for(
                    _client(p).chat.completions.create(
                        model=m,
                        messages=[{"role": "user", "content": "ping"}],
                        max_tokens=5,
                        timeout=15,
                    ),
                    timeout=20,
                )
                _ = r.choices[0].message.content
                lines.append(f"✅ {p['name']} · {m}")
            except Exception as e:
                code = _status_code(e)
                lines.append(f"❌ {p['name']} · {m} → {code or type(e).__name__}: {str(e)[:90]}")
        try:
            await msg.edit_text("\n".join(lines)[:3900])
        except Exception:
            pass
    lines.append("\nNguồn nào ❌ thì xem lại key / tên model (bấm /models).")
    await msg.edit_text("\n".join(lines)[:3900])


async def cmd_models(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = await update.message.reply_text("Đang lấy danh sách model...")
    out: List[str] = []
    for p in PROVIDERS:
        try:
            res = await asyncio.wait_for(_client(p).models.list(), timeout=20)
            ids = [m.id for m in res.data]
            ids.sort()
            out.append(f"── {p['name']} ({len(ids)}) ──")
            out.extend(ids[:40])
        except Exception as e:
            out.append(f"── {p['name']} ── lỗi: {str(e)[:80]}")
        try:
            await msg.edit_text("\n".join(out)[:3900])
        except Exception:
            pass
    out.append("\nCó model 'vision'/'vl'/'flash'/'maverick' thì thường xem được ảnh.")
    out.append("Copy tên đúng vào PROVIDERS trong mani.py là xong.")
    await msg.edit_text("\n".join(out)[:3900])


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
            for h in history[:-1]:
                messages.append({"role": h["role"], "content": h["content"]})
            if need_vision:
                messages.append({"role": "user", "content": content_parts})
            else:
                messages.append({"role": "user", "content": note})

            placeholder = await msg.reply_text("▌")
            pname, mname, reply = await call_with_fallback(messages, need_vision, placeholder)
            last_used["provider"], last_used["model"] = pname, mname
            log.info("trả lời bằng %s/%s", pname, mname)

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
                text = ("⚠️ Tất cả nguồn đang nghẽn (429).\n"
                        "Thử lại sau ít phút, hoặc bấm /test xem nguồn nào còn sống.")
            elif "vision" in str(e).lower() or "image" in str(e).lower():
                text = ("⚠️ Nguồn đang dùng không xem được ảnh.\n"
                        "Bấm /test để xem nguồn nào có vision còn sống.")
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
    if not PROVIDERS:
        raise SystemExit("Không có provider nào có key")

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
    app.add_handler(CommandHandler("test", cmd_test))
    app.add_handler(CommandHandler("models", cmd_models))
    app.add_handler(
        MessageHandler(
            (filters.TEXT | filters.PHOTO | filters.VIDEO | filters.VIDEO_NOTE |
             filters.ANIMATION | filters.Document.ALL | filters.Sticker.ALL)
            & ~filters.COMMAND,
            chat_ai,
        )
    )
    log.info("Bot Nghiaxz Dev đang chạy... nguồn: %s",
             ", ".join(p["name"] for p in PROVIDERS))
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()