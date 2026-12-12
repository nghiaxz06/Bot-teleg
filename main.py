#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mani.py — Bot RE iOS cho Nghiaxz Dev
Sửa: nhận ẢNH • VIDEO (kể cả video dài) • FILE • LINK, fallback nhiều provider, deep scan IPA.

Chạy:
    export BOT_TOKEN="token bot"
    export GROQ_KEY="gsk_..."
    export GEMINI_KEY="..."
    pip install "python-telegram-bot>=21" openai requests beautifulsoup4 lief
    apt install -y ffmpeg
    python mani.py
"""

import os
import re
import io
import json
import time
import base64
import asyncio
import logging
import shutil
import subprocess
import tempfile
import zipfile
import plistlib
from typing import Any, Dict, List, Optional, Tuple

import requests
try:
    from bs4 import BeautifulSoup
    HAS_BS4 = True
except Exception:                      # thiếu bs4 vẫn chạy, chỉ bóc HTML thô hơn
    HAS_BS4 = False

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

try:
    import lief  # chỉ dùng để đọc Mach-O, thiếu vẫn chạy
    HAS_LIEF = True
except Exception:
    HAS_LIEF = False

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("mani")

# ─────────────────────────── CẤU HÌNH ───────────────────────────

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()

# Nếu m chạy Bot API server local (--local) thì set cái này để bỏ giới hạn 20MB
BOT_API_BASE = os.getenv("BOT_API_BASE", "https://api.telegram.org").rstrip("/")


def _env_key(name: str, default: str) -> str:
    return os.getenv(name, "").strip() or default


GROQ_KEY = _env_key("GROQ_KEY", "")
GEMINI_KEY = _env_key("GEMINI_KEY", "")
DEEPSEEK_KEY = _env_key("DEEPSEEK_KEY", "")

# Thứ tự = thứ tự ưu tiên. Con đầu nghẽn/429 thì tự nhảy con sau.
PROVIDERS: List[Dict[str, Any]] = [
    {
        "name": "groq",
        "base": "https://api.groq.com/openai/v1",
        "key": GROQ_KEY,
        "text": ["llama-3.3-70b-versatile", "qwen/qwen3-32b"],
        "vision": ["meta-llama/llama-4-scout-17b-16e-instruct",
                   "meta-llama/llama-4-maverick-17b-128e-instruct"],
        "max_tokens": 2500,
    },
    {
        "name": "gemini",
        "base": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "key": GEMINI_KEY,
        "text": ["gemini-flash-latest", "gemini-2.5-flash"],
        "vision": ["gemini-flash-latest", "gemini-2.5-flash"],
        "max_tokens": 3000,
    },
    {
        "name": "deepseek",
        "base": "https://api.deepseek.com/v1",
        "key": DEEPSEEK_KEY,
        "text": ["deepseek-chat"],
        "vision": [],
        "max_tokens": 3000,
    },
]
PROVIDERS = [p for p in PROVIDERS if p.get("key")]

MAX_HISTORY = 8                 # số lượt giữ lại (giảm cho nhanh + đỡ token)
MAX_REPLY_CHARS = 3800          # Telegram giới hạn 4096
REQUEST_TIMEOUT = 60.0
# Bot API thường chỉ cho getFile tải tối đa 20MB. Chạy --local thì bỏ được.
TG_DOWNLOAD_LIMIT = 20 * 1024 * 1024
MAX_TEXT_FILE_CHARS = 60_000
MAX_LINK_CHARS = 8_000
MAX_FRAMES = 6                  # số frame cắt từ 1 video
FRAME_WIDTH = 640
MAX_IMAGE_BYTES = 6 * 1024 * 1024

CODE_EXT = {
    ".py", ".m", ".mm", ".swift", ".c", ".h", ".cpp", ".hpp", ".cs", ".java",
    ".kt", ".js", ".ts", ".jsx", ".tsx", ".json", ".plist", ".txt", ".md",
    ".lua", ".sh", ".bash", ".php", ".rb", ".go", ".rs", ".xml", ".yaml",
    ".yml", ".log", ".diff", ".patch", ".sql", ".conf", ".ini", ".strings",
}
IMG_EXT = {".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".heic"}
VID_EXT = {".mp4", ".mov", ".m4v", ".webm", ".mkv", ".avi", ".3gp"}

SYSTEM_PROMPT = (
    "Mày là chuyên gia Reverse Engineering iOS, hỗ trợ Nghiaxz Dev.\n"
    "Phạm vi: phân tích IPA/Mach-O/dylib/framework/plist, tìm key-api-token bị giấu, "
    "đọc log lỗi, build/sign/repack, Unity IL2CPP metadata, hook & patch.\n"
    "Khi user gửi ảnh: đọc kỹ chữ trong ảnh (log, hex, menu, màn hình lỗi) rồi nói chính xác thấy gì.\n"
    "Trả lời tiếng Việt, xưng mày-tao, ngắn gọn, đi thẳng vào việc, đưa lệnh/code cụ thể khi cần."
)

_clients: Dict[str, AsyncOpenAI] = {}
user_histories: Dict[int, List[dict]] = {}
user_locks: Dict[int, asyncio.Lock] = {}
user_tmpdirs: Dict[int, str] = {}


def _client(p: Dict[str, Any]) -> AsyncOpenAI:
    if p["name"] not in _clients:
        _clients[p["name"]] = AsyncOpenAI(
            api_key=p["key"], base_url=p["base"],
            timeout=REQUEST_TIMEOUT, max_retries=0,
        )
    return _clients[p["name"]]


def _lock(user_id: int) -> asyncio.Lock:
    if user_id not in user_locks:
        user_locks[user_id] = asyncio.Lock()
    return user_locks[user_id]


def _tmpdir(user_id: int) -> str:
    if user_id not in user_tmpdirs:
        user_tmpdirs[user_id] = tempfile.mkdtemp(prefix=f"mani_{user_id}_")
    return user_tmpdirs[user_id]


def _human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}GB"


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


def _status_code(err: Exception) -> Optional[int]:
    for attr in ("status_code", "code"):
        v = getattr(err, attr, None)
        if isinstance(v, int):
            return v
    return None


# ─────────────────────────── GỌI MODEL ───────────────────────────

async def _stream_once(provider: Dict[str, Any], model: str, messages: list, placeholder) -> str:
    buf = ""
    last_edit = 0.0
    client = _client(provider)
    stream = await client.chat.completions.create(
        model=model, messages=messages, stream=True, temperature=0.2,
        max_tokens=provider.get("max_tokens", 1400),
    )
    async for chunk in stream:
        choices = getattr(chunk, "choices", None)
        if not choices:
            continue
        piece = getattr(choices[0].delta, "content", None)
        if not piece:
            continue
        buf += piece
        now = time.monotonic()
        if len(buf) > 20 and (now - last_edit > 1.2):
            last_edit = now
            try:
                await placeholder.edit_text(buf[:MAX_REPLY_CHARS] + "…")
            except Exception:
                pass
    return buf.strip()


async def call_with_fallback(
    messages: list, placeholder, need_vision: bool = False
) -> Tuple[str, str, str]:
    last_err: Optional[Exception] = None
    for provider in PROVIDERS:
        models = provider.get("vision") if need_vision else provider.get("text")
        if need_vision and not models:
            continue                      # provider không có mắt thì bỏ qua
        for model in (models or []):
            for attempt in range(2):
                try:
                    text = await _stream_once(provider, model, messages, placeholder)
                    if text:
                        return provider["name"], model, text
                except Exception as e:
                    last_err = e
                    code = _status_code(e)
                    retryable = code in (402, 408, 429, 500, 502, 503, 504) or "timeout" in str(e).lower()
                    log.warning("provider=%s model=%s err=%s", provider["name"], model, e)
                    if not retryable:
                        break
                    await asyncio.sleep(min(1.5 * (2 ** attempt), 6))
    raise last_err or RuntimeError("Không provider nào trả lời được")


# ─────────────────────────── TẢI FILE TỪ TELEGRAM ───────────────────────────

async def _tg_download(context, file_id: str, max_bytes: int = TG_DOWNLOAD_LIMIT) -> Optional[bytes]:
    """Tải file từ Telegram. Trả None nếu quá giới hạn / lỗi."""
    try:
        tg_file = await context.bot.get_file(file_id)
    except Exception as e:
        log.warning("get_file lỗi: %s", e)
        return None

    size = getattr(tg_file, "file_size", None) or 0
    if size and size > max_bytes:
        log.warning("file %s quá lớn (%s)", file_id, _human(size))
        return None

    try:
        data = await tg_file.download_as_bytearray()
        return bytes(data)
    except Exception as e:
        log.warning("download lỗi: %s", e)
        return None


def _img_data_url(raw: bytes) -> Optional[str]:
    if not raw or len(raw) > MAX_IMAGE_BYTES:
        return None
    b64 = base64.b64encode(raw).decode()
    return f"data:image/jpeg;base64,{b64}"


# ─────────────────────────── VIDEO → FRAME ───────────────────────────

def _probe_duration(path: str) -> float:
    try:
        out = subprocess.run(
            ["ffprobe", "-v", "error", "-show_entries", "format=duration",
             "-of", "default=nw=1:nk=1", path],
            capture_output=True, text=True, timeout=30,
        )
        return float(out.stdout.strip() or 0)
    except Exception:
        return 0.0


def _frame_at(path: str, ts: float) -> Optional[bytes]:
    try:
        out = subprocess.run(
            ["ffmpeg", "-hide_banner", "-loglevel", "error", "-ss", f"{max(ts,0):.2f}",
             "-i", path, "-frames:v", "1",
             "-vf", f"scale={FRAME_WIDTH}:-2", "-q:v", "4",
             "-f", "image2pipe", "-vcodec", "mjpeg", "-"],
            capture_output=True, timeout=60,
        )
        return out.stdout if out.stdout else None
    except Exception:
        return None


def video_to_frames(path: str, max_frames: int = MAX_FRAMES) -> Tuple[List[bytes], float]:
    """Cắt frame rải đều theo thời lượng (video dài vẫn phủ được toàn bộ)."""
    dur = _probe_duration(path)
    if dur <= 0:
        one = _frame_at(path, 0)
        return ([one] if one else []), 0.0

    n = max_frames if dur > 20 else max(2, min(max_frames, int(dur // 3) + 1))
    # bỏ 3% đầu/cuối để tránh frame đen
    start, end = dur * 0.03, dur * 0.97
    step = (end - start) / max(n - 1, 1)
    frames = []
    for i in range(n):
        f = _frame_at(path, start + step * i)
        if f:
            frames.append(f)
    if not frames:
        f = _frame_at(path, dur / 2)
        if f:
            frames.append(f)
    return frames, dur


# ─────────────────────────── LINK → TEXT ───────────────────────────

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)


def fetch_url_text(url: str, max_chars: int = MAX_LINK_CHARS) -> str:
    """Tải link về, bóc thành text sạch. Trả chuỗi lỗi nếu không đọc được."""
    try:
        r = requests.get(
            url,
            timeout=25,
            allow_redirects=True,
            headers={
                "User-Agent": ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
                               "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"),
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "vi,en;q=0.8",
            },
        )
    except Exception as e:
        return f"[KHÔNG TẢI ĐƯỢC LINK {url}] {e}"

    ctype = (r.headers.get("content-type") or "").lower()

    if any(k in ctype for k in ("zip", "octet-stream", "ipa", "pdf")):
        return f"[LINK LÀ FILE, KHÔNG PHẢI TRANG WEB] {url} — content-type: {ctype}, size: {len(r.content)}B"

    html = r.text if r.encoding or "charset" not in ctype else r.content.decode("utf-8", "ignore")

    if HAS_BS4:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup(["script", "style", "noscript", "svg", "iframe"]):
            tag.decompose()
        title = (soup.title.get_text(strip=True) if soup.title else "").strip()
        text = soup.get_text("\n", strip=True)
    else:
        title_m = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
        title = re.sub(r"\s+", " ", title_m.group(1)).strip() if title_m else ""
        stripped = re.sub(r"(?is)<(script|style|noscript|svg|iframe)[^>]*>.*?</\1>", " ", html)
        text = re.sub(r"(?s)<[^>]+>", " ", stripped)
        text = text.replace("&nbsp;", " ").replace("&amp;", "&")
    text = re.sub(r"[ \t]{2,}", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)

    out = f"=== NỘI DUNG LINK: {url} ===\n"
    if title:
        out += f"Tiêu đề: {title}\n"
    out += f"HTTP {r.status_code}\n---\n"
    out += text[:max_chars]
    if len(text) > max_chars:
        out += f"\n…[cắt bớt, trang dài {len(text)} ký tự]"
    return out


# ─────────────────────────── IPA: BÓC + DEEP SCAN ───────────────────────────

KEY_PATTERNS = [
    r"sk-[A-Za-z0-9]{20,}",
    r"gsk_[A-Za-z0-9]{20,}",
    r"AIza[0-9A-Za-z\-_]{30,}",
    r"ghp_[A-Za-z0-9]{30,}",
    r"cfut_[A-Za-z0-9]{20,}",
    r"fdis_[A-Za-z0-9]{20,}",
    r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}",
    r"(?i)(api[_-]?key|secret|token|passwd|password)\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{12,}",
    r"https?://[A-Za-z0-9\.\-]{4,}\.[A-Za-z]{2,10}/[A-Za-z0-9/_\-\.]{0,60}",
]
KEY_RE = [re.compile(p) for p in KEY_PATTERNS]
STR_RE = re.compile(rb"[\x20-\x7e]{6,}")

# URL rác không phải key/endpoint thật
NOISE_URL = (
    "apple.com/dtds", "w3.org/", "xmlsoap.org", "purl.org", "schemas.android.com",
    "ns.adobe.com", "apache.org/licenses", "opensource.org/licenses", "json-schema.org",
)


def _is_noise(val: str) -> bool:
    low = val.lower()
    return any(n in low for n in NOISE_URL)


def extract_ipa(filepath: str, dest_root: Optional[str] = None) -> str:
    """Bóc IPA ra thư mục. An toàn với path traversal."""
    base = dest_root or tempfile.mkdtemp(prefix="ipa_")
    out_dir = os.path.join(base, "extract")
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir, ignore_errors=True)
    os.makedirs(out_dir, exist_ok=True)

    with zipfile.ZipFile(filepath) as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/"):
                continue                       # chặn zip-slip
            target = os.path.join(out_dir, name)
            if info.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target) or out_dir, exist_ok=True)
            with zf.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
    return out_dir


def find_app_bundle(extract_dir: str) -> Optional[str]:
    for root, dirs, _files in os.walk(extract_dir):
        for d in dirs:
            if d.endswith(".app"):
                return os.path.join(root, d)
    return None


def _scan_binary_strings(path: str, limit_hits: int = 60) -> List[str]:
    hits: List[str] = []
    seen = set()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(8 * 1024 * 1024)
                if not chunk:
                    break
                for m in STR_RE.finditer(chunk):
                    s = m.group().decode("ascii", "ignore")
                    for rx in KEY_RE:
                        mm = rx.search(s)
                        if mm:
                            val = mm.group(0)
                            if val not in seen and not _is_noise(val):
                                seen.add(val)
                                hits.append(f"{os.path.basename(path)}: {val}")
                                if len(hits) >= limit_hits:
                                    return hits
    except Exception as e:
        log.warning("scan %s lỗi: %s", path, e)
    return hits


def deep_scan_ipa(filepath: str) -> str:
    """Bóc IPA + liệt kê cấu trúc + tìm key/token/URL bị giấu."""
    lines: List[str] = []
    extract_dir = extract_ipa(filepath)
    app = find_app_bundle(extract_dir)

    lines.append(f"=== DEEP SCAN IPA: {os.path.basename(filepath)} ({_human(os.path.getsize(filepath))}) ===")

    if not app:
        lines.append("⚠️ Không tìm thấy .app trong gói (file có thể hỏng / không phải IPA).")
        return "\n".join(lines)

    lines.append(f"Bundle: {os.path.basename(app)}")

    info_plist = os.path.join(app, "Info.plist")
    info: Dict[str, Any] = {}
    if os.path.isfile(info_plist):
        try:
            with open(info_plist, "rb") as f:
                info = plistlib.load(f)
            lines.append(f"Bundle ID: {info.get('CFBundleIdentifier')}")
            lines.append(f"Version: {info.get('CFBundleShortVersionString')} ({info.get('CFBundleVersion')})")
            lines.append(f"Min iOS: {info.get('MinimumOSVersion')}")
            if info.get("CFBundleExecutable"):
                lines.append(f"Executable: {info['CFBundleExecutable']}")
        except Exception as e:
            lines.append(f"Info.plist đọc lỗi: {e}")

    # framework / dylib
    fws, dylibs = [], []
    for root, dirs, files in os.walk(app):
        for d in dirs:
            if d.endswith(".framework"):
                fws.append(d)
        for f in files:
            if f.endswith(".dylib"):
                dylibs.append(os.path.relpath(os.path.join(root, f), app))
    if fws:
        lines.append(f"\nFrameworks ({len(fws)}): " + ", ".join(sorted(set(fws))[:25]))
    if dylibs:
        lines.append(f"\nDylib ({len(dylibs)}): " + ", ".join(sorted(dylibs)[:25]))

    # Frida / jailbreak / mod dấu hiệu
    flags = []
    flat = " ".join(fws + dylibs).lower()
    for kw, label in [("frida", "Frida"), ("substrate", "Cydia Substrate"),
                      ("sylphin", "Sylphin mod"), ("cheat", "Cheat/mod payload"),
                      ("il2cpp", "Unity IL2CPP"), ("finn", "finn.dylib (PPAPIKey?)"),
                      ("apikey", "APIKey SDK"), ("supportvgw", "Supportvgw loader")]:
        if kw in flat:
            flags.append(label)
    if flags:
        lines.append("\nDấu hiệu: " + ", ".join(flags))

    # Mach-O
    exe_path = os.path.join(app, str(info.get("CFBundleExecutable") or "")) if info_plist else ""
    if not (exe_path and os.path.isfile(exe_path)):
        # Info.plist hỏng/thiếu → đoán binary chính = file không có đuôi ở gốc .app
        try:
            for f in os.listdir(app):
                p = os.path.join(app, f)
                if os.path.isfile(p) and not f.endswith((".plist", ".dylib", ".png", ".json")):
                    exe_path = p
                    break
        except Exception:
            pass
    macho = []
    if HAS_LIEF:
        try:
            targets = ([exe_path] if exe_path and os.path.isfile(exe_path) else []) + \
                      [os.path.join(app, d) for d in dylibs[:5]]
            for t in targets:
                try:
                    b = lief.parse(t)
                    if b is None:
                        continue
                    macho.append(f"{os.path.basename(t)}: {type(b).__name__}, arch={[str(a) for a in getattr(b, 'header', b).__dict__.get('cpu_type', [])][:2] or 'n/a'}")
                except Exception:
                    continue
        except Exception as e:
            log.warning("lief lỗi: %s", e)
    else:
        lines.append("\n(lief chưa cài — bỏ qua phần đọc Mach-O header)")

    # Tìm key/token
    scan_targets = []
    if exe_path and os.path.isfile(exe_path):
        scan_targets.append(exe_path)
    for d in dylibs[:8]:
        p = os.path.join(app, d)
        if os.path.isfile(p) and os.path.getsize(p) < 120 * 1024 * 1024:
            scan_targets.append(p)

    hits: List[str] = []
    for t in scan_targets:
        hits.extend(_scan_binary_strings(t, limit_hits=40))
        if len(hits) >= 60:
            break

    # Info.plist / json / strings files
    for root, _dirs, files in os.walk(app):
        for f in files:
            if f.endswith((".plist", ".json")) and os.path.getsize(os.path.join(root, f)) < 2 * 1024 * 1024:
                hits.extend(_scan_binary_strings(os.path.join(root, f), limit_hits=10))
        if len(hits) >= 90:
            break

    if hits:
        uniq = list(dict.fromkeys(hits))[:60]
        lines.append(f"\n=== CHUỖI ĐÁNG NGỜ ({len(uniq)}) ===")
        lines.extend(uniq)
    else:
        lines.append("\nKhông thấy key/token dạng plaintext trong binary (có thể bị mã hoá hoặc lấy từ server).")

    lines.append("\n=== CÂY THƯ MỤC (2 tầng) ===")
    for root, dirs, files in os.walk(app):
        depth = root[len(app):].count(os.sep)
        if depth > 2:
            dirs[:] = []
            continue
        indent = "  " * depth
        lines.append(f"{indent}{os.path.basename(root)}/")
        for f in files[:12]:
            lines.append(f"{indent}  {f}")
        if len(files) > 12:
            lines.append(f"{indent}  …+{len(files) - 12} file")

    return "\n".join(lines)


# ─────────────────────────── BÓC MESSAGE → CONTENT CHO MODEL ───────────────────────────

async def build_user_content(update: Update, context, user_id: int) -> Tuple[List[dict], str, bool]:
    """
    Trả về:
      parts      : list content cho OpenAI-compat (text + image_url)
      note       : mô tả ngắn để lưu history / log
      need_vision: có ảnh hay không
    """
    msg = update.effective_message
    parts: List[dict] = []
    notes: List[str] = []
    need_vision = False
    caption = (msg.caption or "").strip()
    text = (msg.text or "").strip()
    base_text = text or caption

    def add_text(t: str) -> None:
        parts.append({"type": "text", "text": t})

    # ── 1. ẢNH ────────────────────────────────────────────────
    if msg.photo:
        best = msg.photo[-1]
        raw = await _tg_download(context, best.file_id, MAX_IMAGE_BYTES)
        if raw:
            url = _img_data_url(raw)
            if url:
                need_vision = True
                add_text("[ẢNH NGƯỜI DÙNG GỬI — đọc kỹ mọi chữ số/hex/log/menu trong ảnh]")
                parts.append({"type": "image_url", "image_url": {"url": url}})
                notes.append(f"[ảnh {_human(len(raw))}]")
            else:
                notes.append("[ảnh quá lớn, không gửi được]")
        else:
            notes.append("[không tải được ảnh từ Telegram]")

    # ── 2. ẢNH gửi dạng file ──────────────────────────────────
    doc = msg.document
    if doc:
        fname = doc.file_name or "file"
        ext = os.path.splitext(fname)[1].lower()
        size = doc.file_size or 0

        if ext in IMG_EXT or (doc.mime_type or "").startswith("image/"):
            raw = await _tg_download(context, doc.file_id, MAX_IMAGE_BYTES)
            url = _img_data_url(raw or b"")
            if url:
                need_vision = True
                add_text(f"[ẢNH dạng file: {fname}]")
                parts.append({"type": "image_url", "image_url": {"url": url}})
                notes.append(f"[ảnh file {fname}]")
            else:
                notes.append(f"[không tải được ảnh {fname}]")

        elif ext in VID_EXT or (doc.mime_type or "").startswith("video/"):
            raw = await _tg_download(context, doc.file_id, TG_DOWNLOAD_LIMIT)
            if raw:
                tmp = os.path.join(_tmpdir(user_id), fname)
                with open(tmp, "wb") as f:
                    f.write(raw)
                frames, dur = video_to_frames(tmp)
                if frames:
                    need_vision = True
                    add_text(f"[VIDEO: {fname}, dài {dur:.0f}s, cắt {len(frames)} frame rải đều]")
                    for fr in frames:
                        u = _img_data_url(fr)
                        if u:
                            parts.append({"type": "image_url", "image_url": {"url": u}})
                    notes.append(f"[video {fname} {dur:.0f}s → {len(frames)} frame]")
                else:
                    notes.append(f"[video {fname} không cắt được frame — thiếu ffmpeg?]")
                try:
                    os.remove(tmp)
                except Exception:
                    pass
            else:
                notes.append(f"[video {fname} {_human(size)} quá {_human(TG_DOWNLOAD_LIMIT)} → không tải được]")

        elif ext == ".ipa":
            raw = await _tg_download(context, doc.file_id, 45 * 1024 * 1024)
            if raw:
                tmp = os.path.join(_tmpdir(user_id), fname)
                with open(tmp, "wb") as f:
                    f.write(raw)
                status = await msg.reply_text("🔍 Đang bóc IPA và deep scan…")
                try:
                    report = await asyncio.to_thread(deep_scan_ipa, tmp)
                except Exception as e:
                    report = f"Deep scan lỗi: {e}"
                try:
                    await status.delete()
                except Exception:
                    pass
                add_text(f"[KẾT QUẢ DEEP SCAN IPA {fname}]\n{report[:20000]}")
                notes.append(f"[IPA {fname} đã scan]")
                try:
                    shutil.rmtree(os.path.dirname(tmp), ignore_errors=True)
                except Exception:
                    pass
            else:
                notes.append(f"[IPA {fname} {_human(size)} quá lớn để tải]")

        elif ext in CODE_EXT or (doc.mime_type or "").startswith("text/"):
            raw = await _tg_download(context, doc.file_id, 5 * 1024 * 1024)
            if raw:
                try:
                    content = raw.decode("utf-8", "ignore")
                except Exception:
                    content = raw.decode("latin-1", "ignore")
                add_text(f"[FILE: {fname}]\n```\n{content[:MAX_TEXT_FILE_CHARS]}\n```")
                notes.append(f"[file {fname} {_human(len(raw))}]")
            else:
                notes.append(f"[không tải được file {fname}]")

        else:
            notes.append(f"[file {fname} chưa hỗ trợ định dạng {ext or doc.mime_type}]")

    # ── 3. VIDEO thường ───────────────────────────────────────
    if msg.video:
        vid = msg.video
        raw = await _tg_download(context, vid.file_id, TG_DOWNLOAD_LIMIT)
        if raw:
            tmp = os.path.join(_tmpdir(user_id), f"v_{vid.file_unique_id}.mp4")
            with open(tmp, "wb") as f:
                f.write(raw)
            frames, dur = video_to_frames(tmp)
            if frames:
                need_vision = True
                add_text(f"[VIDEO dài {dur:.0f}s — {len(frames)} frame rải đều]")
                for fr in frames:
                    u = _img_data_url(fr)
                    if u:
                        parts.append({"type": "image_url", "image_url": {"url": u}})
                notes.append(f"[video {dur:.0f}s → {len(frames)} frame]")
            try:
                os.remove(tmp)
            except Exception:
                pass
        else:
            # quá 20MB: dùng thumbnail để vẫn "thấy" gì đó
            thumb = getattr(vid, "thumbnail", None)
            if thumb:
                traw = await _tg_download(context, thumb.file_id, MAX_IMAGE_BYTES)
                u = _img_data_url(traw or b"")
                if u:
                    need_vision = True
                    add_text("[VIDEO quá lớn để tải, đây chỉ là thumbnail — nói user gửi clip ngắn hơn hoặc bật local Bot API]")
                    parts.append({"type": "image_url", "image_url": {"url": u}})
            notes.append(f"[video {_human(vid.file_size or 0)} vượt 20MB, chỉ có thumbnail]")

    # ── 4. GIF / animation ────────────────────────────────────
    if msg.animation:
        anim = msg.animation
        raw = await _tg_download(context, anim.file_id, TG_DOWNLOAD_LIMIT)
        if raw:
            tmp = os.path.join(_tmpdir(user_id), f"a_{anim.file_unique_id}.mp4")
            with open(tmp, "wb") as f:
                f.write(raw)
            frames, dur = video_to_frames(tmp, max_frames=4)
            if frames:
                need_vision = True
                add_text(f"[GIF/animation {dur:.0f}s]")
                for fr in frames:
                    u = _img_data_url(fr)
                    if u:
                        parts.append({"type": "image_url", "image_url": {"url": u}})
            try:
                os.remove(tmp)
            except Exception:
                pass

    # ── 5. Voice / audio ──────────────────────────────────────
    voice = msg.voice or msg.audio
    if voice:
        notes.append("[voice/audio — chưa bật nhận dạng giọng nói, nói user gõ text]")

    # ── 6. LINK trong text ────────────────────────────────────
    urls = URL_RE.findall(base_text or "")
    if urls:
        for u in urls[:3]:
            page = await asyncio.to_thread(fetch_url_text, u)
            add_text(page)
            notes.append(f"[link {u[:60]}]")

    # ── 7. Text gốc ───────────────────────────────────────────
    if base_text:
        add_text(base_text)

    if not parts:
        add_text("[user gửi nội dung chưa nhận diện được]")

    return parts, " ".join(notes) or "[text]", need_vision


# ─────────────────────────── HANDLERS ───────────────────────────

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    u = update.effective_user
    await update.message.reply_text(
        f"Xin chào <b>{u.first_name}</b>! 👋\n"
        f"AI của <b>Nghiaxz Dev</b> — chuyên RE iOS.\n\n"
        f"Gửi được: tin nhắn · ảnh · video · file code · .ipa · link\n"
        f"Lệnh: /reset /model /test /models /help",
        parse_mode="HTML",
    )


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(
        "/reset — xoá trí nhớ\n"
        "/model — xem lần trả lời gần nhất dùng nguồn nào\n"
        "/test — ping từng provider\n"
        "/models — liệt kê model khả dụng từng provider\n\n"
        "Gửi ảnh (kể cả ảnh dạng file), video, .ipa, file code, hoặc dán link — bot tự xử lý."
    )


async def reset_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_histories[update.effective_user.id] = []
    await update.message.reply_text("🧹 Đã xoá trí nhớ.")


async def model_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    h = context.user_data.get("last_model")
    if h:
        await update.message.reply_text(f"Lần trả lời gần nhất: {h}")
    else:
        await update.message.reply_text("Chưa có lượt nào trong phiên này.")


async def test_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = await update.message.reply_text("🔌 Đang ping từng provider…")
    lines = []
    for p in PROVIDERS:
        model = (p.get("text") or [None])[0]
        if not model:
            continue
        try:
            r = await _client(p).chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": "ping"}],
                max_tokens=5,
            )
            if r.choices:
                lines.append(f"✅ {p['name']} / {model}")
        except Exception as e:
            lines.append(f"❌ {p['name']} / {model} — {str(e)[:120]}")
    await msg.edit_text("\n".join(lines) or "Không có provider nào có key.")


async def models_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = await update.message.reply_text("📋 Đang lấy danh sách model…")
    out = []
    for p in PROVIDERS:
        try:
            r = requests.get(
                f"{p['base'].rstrip('/')}/models",
                headers={"Authorization": f"Bearer {p['key']}"},
                timeout=20,
            )
            ids = [m.get("id", "") for m in (r.json().get("data") or [])]
            out.append(f"[{p['name']}] {len(ids)} model:\n" + "\n".join(ids[:25]))
        except Exception as e:
            out.append(f"[{p['name']}] lỗi: {str(e)[:120]}")
    await msg.edit_text(("\n\n".join(out))[:4000] or "trống")


async def on_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.effective_message
    user = update.effective_user
    if not msg or not user:
        return

    uid = user.id
    lock = _lock(uid)
    if lock.locked():
        await msg.reply_text("⏳ Đang xử lý tin trước, đợi xíu…")
        return

    async with lock:
        placeholder = None
        try:
            await context.bot.send_chat_action(chat_id=msg.chat_id, action=ChatAction.TYPING)

            parts, note, need_vision = await build_user_content(update, context, uid)

            history = user_histories.setdefault(uid, [])
            messages = [{"role": "system", "content": SYSTEM_PROMPT}]
            messages.extend(history[-MAX_HISTORY:])
            messages.append({"role": "user", "content": parts})

            placeholder = await msg.reply_text("▌")

            provider, model, answer = None, None, ""
            try:
                provider, model, answer = await call_with_fallback(messages, placeholder, need_vision)
            except Exception as vision_err:
                if not need_vision:
                    raise
                # hết đường có mắt → trả lời bằng text, kèm giải thích
                log.warning("vision fail, fallback text-only: %s", vision_err)
                text_parts = [p for p in parts
                              if isinstance(p, dict) and p.get("type") == "text"]
                text_parts.append({
                    "type": "text",
                    "text": "[HỆ THỐNG] Model xem ảnh đang nghẽn nên ảnh không đọc được. "
                            "Nói user thử lại sau ít phút.",
                })
                messages[-1] = {"role": "user", "content": text_parts}
                provider, model, answer = await call_with_fallback(messages, placeholder, False)
            context.user_data["last_model"] = f"{provider} / {model}"

            if not answer:
                answer = "Không có nội dung trả về."

            chunks = _split(answer)
            try:
                await placeholder.edit_text(chunks[0])
            except Exception:
                await msg.reply_text(chunks[0])
            for c in chunks[1:]:
                await msg.reply_text(c)

            # history chỉ lưu text, KHÔNG lưu ảnh (tránh phình token)
            plain_user = " ".join(x.get("text", "") for x in parts if isinstance(x, dict) and x.get("type") == "text")
            history.append({"role": "user", "content": (plain_user or note)[:4000]})
            history.append({"role": "assistant", "content": answer[:4000]})
            user_histories[uid] = history[-(MAX_HISTORY * 2):]

        except Exception as e:
            log.exception("on_message lỗi")
            err = f"⚠️ Lỗi: {str(e)[:300]}"
            if placeholder is not None:
                try:
                    await placeholder.edit_text(err)
                    return
                except Exception:
                    pass
            try:
                await msg.reply_text(err)
            except Exception:
                pass


def main() -> None:
    if not BOT_TOKEN:
        print("❌ Thiếu BOT_TOKEN")
        return
    if not PROVIDERS:
        print("❌ Không có API key nào (GROQ_KEY / GEMINI_KEY / DEEPSEEK_KEY)")
        return

    app = Application.builder().token(BOT_TOKEN).read_timeout(90).write_timeout(90).build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("reset", reset_cmd))
    app.add_handler(CommandHandler("model", model_cmd))
    app.add_handler(CommandHandler("test", test_cmd))
    app.add_handler(CommandHandler("models", models_cmd))

    media_filter = (
        filters.TEXT
        | filters.PHOTO
        | filters.VIDEO
        | filters.ANIMATION
        | filters.Document.ALL
        | filters.VOICE
        | filters.AUDIO
    ) & ~filters.COMMAND

    app.add_handler(MessageHandler(media_filter, on_message))

    print("Bot Nghiaxz Dev đang chạy…")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()