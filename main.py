import asyncio
import base64
import io
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import zipfile
from typing import Any, Dict, List, Optional, Set, Tuple

from bs4 import BeautifulSoup
import httpx
from openai import AsyncOpenAI
import requests
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("mani")

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
GROQ_KEY = os.getenv("GROQ_KEY", "").strip()
GEMINI_KEY = os.getenv("GEMINI_KEY", "").strip()
DEEPSEEK_KEY = os.getenv("DEEPSEEK_KEY", "").strip()
SAMBANOVA_KEY = os.getenv("SAMBANOVA_KEY", "").strip()
CLOUDCODE_KEY = os.getenv("CLOUDCODE_KEY", "").strip()
MAPBOX_KEY = os.getenv("MAPBOX_KEY", "").strip()
CLOUDFLARE_KEY = os.getenv("CLOUDFLARE_KEY", "").strip()
CLOUDFLARE_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
CLOUDFLARE_AI_MODEL = os.getenv("CLOUDFLARE_AI_MODEL", "@cf/meta/llama-3.1-8b-instruct").strip()


def _parse_admin_ids(raw: str) -> Set[int]:
    ids: Set[int] = set()
    for part in raw.split(","):
        item = part.strip()
        if item.isdigit():
            ids.add(int(item))
    return ids


ADMIN_IDS: Set[int] = _parse_admin_ids(os.getenv("ADMIN_IDS", ""))

PROVIDERS: List[Dict[str, Any]] = [
    {
        "name": "groq",
        "base": "https://api.groq.com/openai/v1",
        "key": GROQ_KEY,
        "text": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant"],
        "vision": [],
        "max_tokens": 3500,
        "timeout": 18.0,
    },
    {
        "name": "sambanova",
        "base": "https://api.sambanova.ai/v1",
        "key": SAMBANOVA_KEY,
        "text": ["Meta-Llama-3.3-70B-Instruct", "Meta-Llama-3.1-8B-Instruct"],
        "vision": [],
        "max_tokens": 3500,
        "timeout": 20.0,
    },
    {
        "name": "deepseek",
        "base": "https://api.deepseek.com",
        "key": DEEPSEEK_KEY,
        "text": ["deepseek-chat"],
        "vision": [],
        "max_tokens": 3500,
        "timeout": 20.0,
    },
    {
        "name": "gemini",
        "base": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "key": GEMINI_KEY,
        "text": ["gemini-2.5-flash", "gemini-2.0-flash"],
        "vision": ["gemini-2.5-flash", "gemini-2.0-flash"],
        "max_tokens": 3500,
        "timeout": 30.0,
    },
]
PROVIDERS = [p for p in PROVIDERS if p.get("key")]

MAX_TG_DOWNLOAD = 50 * 1024 * 1024
MAX_UPLOAD_DIR_MB = max(10, int(os.getenv("MAX_UPLOAD_DIR_MB", "500")))
MAX_UPLOAD_DIR_BYTES = MAX_UPLOAD_DIR_MB * 1024 * 1024
MAX_HISTORY = 10
MAX_REPLY_CHARS = 3800
URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+")

DATA_DIR = os.getenv("DATA_DIR", "/data")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
DB_PATH = os.path.join(DATA_DIR, "history.db")
os.makedirs(UPLOAD_DIR, exist_ok=True)

ARM64_RET_TRUE = list(b"\x20\x00\x80\x52\xc0\x03\x5f\xd6")

BASE_SYSTEM_PROMPT = (
    "You are 'The General', a technical assistant for software, binary analysis, web/link inspection, "
    "and visual/video analysis.\n"
    "Respond clearly and directly in Vietnamese.\n"
    "Format responses cleanly using Markdown: bold key terms, use triple backticks with language tags for code, "
    "and use concise lists for procedures."
)

SKILL_PROMPTS = {
    "frida": "\n[MODE]: Write concise, working Frida JavaScript hooks and instrumentation snippets.",
    "theos": "\n[MODE]: Write Theos/Logos tweaks, Makefiles, and plist filters for iOS.",
    "lief": "\n[MODE]: Write Python scripts using LIEF to inspect and patch Mach-O/ELF binaries.",
    "exploit": "\n[MODE]: Analyze binary protections, anti-debug checks, and runtime verification flows.",
}

_http_client: Optional[httpx.AsyncClient] = None
_clients: Dict[str, AsyncOpenAI] = {}
_dead_models: Set[Tuple[str, str]] = set()
user_locks: Dict[int, asyncio.Lock] = {}
user_skills: Dict[int, str] = {}
user_files: Dict[int, str] = {}


def _get_http_client() -> httpx.AsyncClient:
    global _http_client
    if _http_client is None or _http_client.is_closed:
        limits = httpx.Limits(max_connections=100, max_keepalive_connections=30, keepalive_expiry=30.0)
        _http_client = httpx.AsyncClient(limits=limits, timeout=25.0)
    return _http_client


def _cleanup_upload_dir(max_bytes: int = MAX_UPLOAD_DIR_BYTES, keep_path: Optional[str] = None) -> List[str]:
    removed: List[str] = []
    if not os.path.isdir(UPLOAD_DIR):
        return removed

    entries: List[Tuple[float, str, int]] = []
    total_size = 0
    for name in os.listdir(UPLOAD_DIR):
        fp = os.path.join(UPLOAD_DIR, name)
        if not os.path.isfile(fp):
            continue
        try:
            st = os.stat(fp)
            total_size += st.st_size
            entries.append((st.st_mtime, fp, st.st_size))
        except Exception:
            continue

    if total_size <= max_bytes:
        return removed

    entries.sort(key=lambda item: (0 if item[1].lower().endswith(".ipa") else 1, item[0]))
    for _, fp, sz in entries:
        if total_size <= max_bytes:
            break
        if keep_path and os.path.abspath(fp) == os.path.abspath(keep_path):
            continue
        try:
            os.remove(fp)
            total_size -= sz
            removed.append(os.path.basename(fp))
        except Exception as e:
            log.warning("cleanup remove failed for %s: %s", fp, e)

    return removed


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                role TEXT,
                content TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


def save_message(user_id: int, role: str, content: str) -> None:
    try:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        try:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO chat_history (user_id, role, content) VALUES (?, ?, ?)",
                (user_id, role, content),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        log.warning("save_message error: %s", e)


def get_history(user_id: int, limit: int = MAX_HISTORY) -> List[Dict[str, str]]:
    try:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        try:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT role, content FROM (
                    SELECT role, content, id FROM chat_history
                    WHERE user_id = ? ORDER BY id DESC LIMIT ?
                ) ORDER BY id ASC
                """,
                (user_id, limit),
            )
            rows = cursor.fetchall()
            return [{"role": row[0], "content": row[1]} for row in rows]
        finally:
            conn.close()
    except Exception as e:
        log.warning("get_history error: %s", e)
        return []


def clear_history_db(user_id: int) -> None:
    try:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        try:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM chat_history WHERE user_id = ?", (user_id,))
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        log.warning("clear_history_db error: %s", e)


def _client(provider: Dict[str, Any]) -> AsyncOpenAI:
    name = provider["name"]
    if name not in _clients:
        timeout = float(provider.get("timeout", 20.0))
        _clients[name] = AsyncOpenAI(
            api_key=provider["key"],
            base_url=provider["base"],
            http_client=_get_http_client(),
            timeout=timeout,
            max_retries=0,
        )
    return _clients[name]


def _lock(user_id: int) -> asyncio.Lock:
    if user_id not in user_locks:
        user_locks[user_id] = asyncio.Lock()
    return user_locks[user_id]


def _split(text: str, size: int = MAX_REPLY_CHARS) -> List[str]:
    if len(text) <= size:
        return [text] if text else [""]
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


async def _edit_md(msg_obj: Any, text: str) -> None:
    snippet = text[:4000]
    try:
        await msg_obj.edit_text(snippet, parse_mode="Markdown")
    except Exception:
        try:
            await msg_obj.edit_text(snippet)
        except Exception as e:
            log.debug("edit_text failed: %s", e)


async def _reply_md(msg_obj: Any, text: str) -> None:
    for chunk in _split(text):
        try:
            await msg_obj.reply_text(chunk, parse_mode="Markdown")
        except Exception:
            await msg_obj.reply_text(chunk)


def _is_fatal_model_or_billing_err(err: Exception) -> bool:
    msg = str(err).lower()
    code = getattr(err, "status_code", None)
    if code in (400, 401, 402, 403, 404):
        return True
    return any(tok in msg for tok in ("decommissioned", "insufficient balance", "quota", "invalid api key", "not found"))


async def _stream_once(provider: Dict[str, Any], model: str, messages: list, placeholder: Any) -> str:
    buf = ""
    last_edit = time.monotonic()
    last_len = 0
    client = _client(provider)
    per_timeout = float(provider.get("timeout", 20.0))

    async def _consume() -> str:
        nonlocal buf, last_edit, last_len
        stream = await client.chat.completions.create(
            model=model,
            messages=messages,
            stream=True,
            temperature=0.3,
            max_tokens=provider.get("max_tokens", 3500),
        )
        async for chunk in stream:
            if not getattr(chunk, "choices", None):
                continue
            piece = getattr(chunk.choices[0].delta, "content", None)
            if not piece:
                continue
            buf += piece
            now = time.monotonic()
            if (len(buf) - last_len >= 160) and (now - last_edit >= 1.5):
                last_edit = now
                last_len = len(buf)
                asyncio.create_task(_edit_md(placeholder, buf[:MAX_REPLY_CHARS] + "..."))
        return buf.strip()

    return await asyncio.wait_for(_consume(), timeout=per_timeout)


async def call_with_fallback(messages: list, need_vision: bool, placeholder: Any) -> Tuple[str, str, str]:
    if not PROVIDERS:
        raise RuntimeError("Chưa cấu hình API key nào.")
    last_err: Optional[Exception] = None
    for provider in PROVIDERS:
        pname = provider["name"]
        models = provider.get("vision") if need_vision else provider.get("text")
        if not models:
            continue
        for model in models:
            if (pname, model) in _dead_models:
                continue
            try:
                text = await _stream_once(provider, model, messages, placeholder)
                if text:
                    return pname, model, text
            except Exception as e:
                last_err = e
                log.warning("Provider %s/%s failed: %s", pname, model, e)
                if _is_fatal_model_or_billing_err(e):
                    _dead_models.add((pname, model))
                    if "insufficient balance" in str(e).lower() or "quota" in str(e).lower():
                        break
                if need_vision:
                    break
    raise last_err or RuntimeError("Tất cả provider đều lỗi hoặc hết quota.")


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
        log.warning("_tg_download failed: %s", e)
        return None


def _pick_frame_count(duration_sec: Optional[float]) -> int:
    if not duration_sec or duration_sec <= 0:
        return 12
    if duration_sec <= 30:
        return 10
    if duration_sec <= 120:
        return 16
    if duration_sec <= 600:
        return 20
    return 24


def _extract_video_frames(data: bytes, duration_hint: Optional[float] = None) -> Tuple[List[bytes], float]:
    if not shutil.which("ffmpeg"):
        return [], 0.0
    tmpdir = tempfile.mkdtemp(prefix="fr_")
    try:
        src = os.path.join(tmpdir, "in.bin")
        with open(src, "wb") as fh:
            fh.write(data)

        dur = float(duration_hint or 0.0)
        if dur <= 0 and shutil.which("ffprobe"):
            try:
                probe_cmd = [
                    "ffprobe",
                    "-v",
                    "error",
                    "-show_entries",
                    "format=duration",
                    "-of",
                    "default=noprint_wrappers=1:nokey=1",
                    src,
                ]
                dur = float(subprocess.check_output(probe_cmd, timeout=15).decode().strip())
            except Exception:
                dur = 0.0

        max_frames = _pick_frame_count(dur if dur > 0 else None)
        fps_val = (max_frames / dur) if dur > 0 else 0.5

        out_pat = os.path.join(tmpdir, "f_%02d.jpg")
        subprocess.run(
            [
                "ffmpeg",
                "-hide_banner",
                "-loglevel",
                "error",
                "-y",
                "-i",
                src,
                "-vf",
                f"fps={fps_val:.6f},scale=640:-2",
                "-frames:v",
                str(max_frames),
                "-q:v",
                "5",
                out_pat,
            ],
            timeout=120,
        )
        frames = []
        for name in sorted(os.listdir(tmpdir)):
            if name.startswith("f_") and name.endswith(".jpg"):
                with open(os.path.join(tmpdir, name), "rb") as fh:
                    frames.append(fh.read())
        return frames, dur
    except Exception as e:
        log.warning("_extract_video_frames failed: %s", e)
        return [], 0.0
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _sync_fetch_url(url: str) -> str:
    try:
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        }
        res = requests.get(url, headers=headers, timeout=12, allow_redirects=True)
        if res.status_code == 200 and res.text:
            soup = BeautifulSoup(res.text, "html.parser")
            title = (soup.title.string.strip() if soup.title and soup.title.string else "")
            for tag in soup(["script", "style", "noscript", "svg"]):
                tag.decompose()
            text = re.sub(r"\s+", " ", soup.get_text(separator=" ", strip=True)).strip()
            if len(text) > 150:
                header = f"Title: {title}\nURL: {res.url}\n\n" if title else f"URL: {res.url}\n\n"
                return (header + text)[:16000]
    except Exception:
        pass

    try:
        res = requests.get(f"https://r.jina.ai/{url}", timeout=18)
        if res.status_code == 200 and res.text.strip():
            return res.text.strip()[:16000]
    except Exception:
        pass
    return f"Không đọc được nội dung từ {url}."


def _fetch_github_repo(repo_url: str) -> str:
    try:
        match = re.search(r"github\.com/([^/]+)/([^/]+)", repo_url)
        if not match:
            return "URL GitHub không hợp lệ."
        owner, repo = match.groups()
        repo = repo.replace(".git", "")
        meta = requests.get(f"https://api.github.com/repos/{owner}/{repo}", timeout=10)
        if meta.status_code != 200:
            return _sync_fetch_url(repo_url)

        branch_data = requests.get(f"https://api.github.com/repos/{owner}/{repo}/branches", timeout=10).json()
        default_branch = "main"
        if isinstance(branch_data, list):
            branch_names = [b["name"] for b in branch_data if "name" in b]
            if "main" in branch_names:
                default_branch = "main"
            elif "master" in branch_names:
                default_branch = "master"
            elif branch_names:
                default_branch = branch_names[0]

        tree = (
            requests.get(
                f"https://api.github.com/repos/{owner}/{repo}/git/trees/{default_branch}?recursive=1",
                timeout=10,
            )
            .json()
            .get("tree", [])
        )
        valid_exts = (".py", ".js", ".ts", ".go", ".rs", ".c", ".cpp", ".h", ".md", ".json", ".txt", ".swift")
        files = [
            f for f in tree
            if f.get("type") == "blob" and f.get("path", "").endswith(valid_exts) and f.get("size", 0) < 20000
        ]
        files.sort(key=lambda x: (0 if "readme" in x["path"].lower() else 1, len(x["path"])))
        repo_content = f"**Repo: {owner}/{repo}**\n\n"
        for f in files[:6]:
            file_res = requests.get(
                f"https://raw.githubusercontent.com/{owner}/{repo}/{default_branch}/{f['path']}",
                timeout=10,
            )
            if file_res.status_code == 200:
                repo_content += f"--- File: {f['path']} ---\n```\n{file_res.text}\n```\n\n"
        return repo_content[:20000]
    except Exception as e:
        return f"Lỗi đọc GitHub: {e}"


async def _enrich_with_links(text: str, max_urls: int = 3) -> str:
    urls = URL_PATTERN.findall(text)
    if not urls:
        return text
    unique_urls: List[str] = []
    for u in urls:
        clean_u = u.rstrip(".,;:!?")
        if clean_u not in unique_urls:
            unique_urls.append(clean_u)
        if len(unique_urls) >= max_urls:
            break

    tasks = [
        asyncio.to_thread(_fetch_github_repo, u) if "github.com" in u else asyncio.to_thread(_sync_fetch_url, u)
        for u in unique_urls
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    enriched = text
    for u, res in zip(unique_urls, results):
        content = f"Lỗi đọc link: {res}" if isinstance(res, Exception) else str(res)
        enriched += f"\n\n[Nội dung từ {u}]:\n{content}"
    return enriched


async def call_mapbox_geocode(query: str, limit: int = 3) -> str:
    if not MAPBOX_KEY:
        return "Chưa cấu hình MAPBOX_KEY."
    client = _get_http_client()
    resp = await client.get(
        "https://api.mapbox.com/search/geocode/v6/forward",
        params={"q": query, "access_token": MAPBOX_KEY, "limit": limit, "language": "vi"},
        timeout=15.0,
    )
    resp.raise_for_status()
    data = resp.json()
    features = data.get("features") or []
    if not features:
        return f"Không tìm thấy địa điểm cho: `{query}`"

    lines = [f"**Kết quả Mapbox cho:** `{query}`\n"]
    for feat in features:
        props = feat.get("properties") or {}
        coords = (feat.get("geometry") or {}).get("coordinates") or []
        full_addr = props.get("full_address") or props.get("name") or "N/A"
        if len(coords) >= 2:
            lines.append(f"- **{full_addr}** (`lat: {coords[1]}, lon: {coords[0]}`)")
        else:
            lines.append(f"- **{full_addr}**")
    return "\n".join(lines)


async def call_cloudflare_ai(prompt: str, model: str = CLOUDFLARE_AI_MODEL) -> str:
    if not CLOUDFLARE_KEY or not CLOUDFLARE_ACCOUNT_ID:
        return "Cần cấu hình cả `CLOUDFLARE_KEY` và `CLOUDFLARE_ACCOUNT_ID`."
    url = f"https://api.cloudflare.com/client/v4/accounts/{CLOUDFLARE_ACCOUNT_ID}/ai/run/{model}"
    client = _get_http_client()
    resp = await client.post(
        url,
        headers={"Authorization": f"Bearer {CLOUDFLARE_KEY}", "Content-Type": "application/json"},
        json={"prompt": prompt},
        timeout=25.0,
    )
    resp.raise_for_status()
    payload = resp.json()
    if not payload.get("success"):
        return f"Cloudflare AI lỗi: {payload.get('errors')}"
    result = payload.get("result") or {}
    if isinstance(result, dict):
        return (result.get("response") or str(result)).strip()
    return str(result).strip()


def _extract_ipa(filepath: str) -> Tuple[Optional[str], str]:
    extract_dir = filepath + "_extract"
    if os.path.exists(extract_dir):
        shutil.rmtree(extract_dir)
    os.makedirs(extract_dir, exist_ok=True)
    try:
        with zipfile.ZipFile(filepath, "r") as zip_ref:
            zip_ref.extractall(extract_dir)
    except Exception as e:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return None, f"Lỗi giải nén: {e}"

    app_dir = None
    for root, dirs, _ in os.walk(os.path.join(extract_dir, "Payload")):
        for d in dirs:
            if d.endswith(".app"):
                app_dir = os.path.join(root, d)
                break
        if app_dir:
            break
    if not app_dir:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return None, "Không tìm thấy Payload/AppName.app"
    return extract_dir, app_dir


def _find_binary(app_dir: str) -> Optional[str]:
    macho_magics = {b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"}
    app_name = os.path.basename(app_dir).replace(".app", "")
    binary_path = os.path.join(app_dir, app_name)
    if os.path.exists(binary_path) and os.path.isfile(binary_path):
        return binary_path
    for f in os.listdir(app_dir):
        fp = os.path.join(app_dir, f)
        if os.path.isfile(fp):
            try:
                with open(fp, "rb") as check_f:
                    if check_f.read(4) in macho_magics:
                        return fp
            except Exception:
                pass
    return None


def _repack_ipa(extract_dir: str, out_path: str) -> bool:
    try:
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zipf:
            for root, _, files in os.walk(extract_dir):
                for file in files:
                    file_path = os.path.join(root, file)
                    zipf.write(file_path, os.path.relpath(file_path, extract_dir))
        return True
    except Exception as e:
        log.warning("_repack_ipa failed: %s", e)
        return False


def _patch_arm64_binary_with_lief(binary_path: str, keywords: List[str]) -> Tuple[int, List[str]]:
    import lief

    parsed = lief.parse(binary_path)
    if parsed is None:
        raise RuntimeError("Không parse được binary.")

    target = parsed
    if hasattr(parsed, "take") and hasattr(lief.MachO, "HEADER_CPU_TYPE"):
        arm64_slice = parsed.take(lief.MachO.HEADER_CPU_TYPE.ARM64)
        if arm64_slice is not None:
            target = arm64_slice

    if getattr(target, "header", None) is not None and hasattr(lief.MachO, "HEADER_CPU_TYPE"):
        cpu_type = getattr(target.header, "cpu_type", None)
        if cpu_type not in (None, lief.MachO.HEADER_CPU_TYPE.ARM64):
            raise RuntimeError(f"Kiến trúc không phải ARM64: {cpu_type}")

    patched_count = 0
    details: List[str] = []
    seen_addrs: Set[int] = set()

    for func in getattr(target, "functions", []):
        name = getattr(func, "name", "") or ""
        addr = getattr(func, "address", 0) or 0
        if not addr or addr in seen_addrs:
            continue
        if any(k in name.lower() for k in keywords):
            try:
                target.patch_address(addr, ARM64_RET_TRUE)
                seen_addrs.add(addr)
                patched_count += 1
                details.append(f"- `{name}` @ `0x{addr:x}`")
            except Exception as err:
                details.append(f"- Lỗi patch `{name}` @ `0x{addr:x}`: {err}")

    if patched_count > 0:
        target.write(binary_path)
    return patched_count, details


def _auto_patch_and_repack(filepath: str) -> Tuple[str, str]:
    extract_dir, app_dir = _extract_ipa(filepath)
    if not extract_dir:
        return app_dir, ""
    try:
        binary_path = _find_binary(app_dir)
        if not binary_path:
            return "Không tìm thấy file thực thi.", ""
        msg_log = f"Binary: `{os.path.basename(binary_path)}`\n\n"
        keywords = ["isvip", "ispremium", "checklicense", "checkreceipt", "isvalid", "ispro", "verify", "auth"]
        try:
            patched_count, details = _patch_arm64_binary_with_lief(binary_path, keywords)
            if patched_count > 0:
                msg_log += f"Đã patch {patched_count} hàm ARM64:\n" + "\n".join(details[:25]) + "\n"
            else:
                msg_log += "Không tìm thấy hàm khớp từ khóa.\n"
        except Exception as e:
            msg_log += f"Lỗi patch: {e}\n"

        out_name = os.path.basename(filepath).replace(".ipa", "_patched.ipa")
        out_path = os.path.join(UPLOAD_DIR, out_name)
        if _repack_ipa(extract_dir, out_path):
            removed = _cleanup_upload_dir(keep_path=out_path)
            if removed:
                msg_log += f"Đã dọn {len(removed)} file cũ do vượt ngưỡng {MAX_UPLOAD_DIR_MB}MB.\n"
            return msg_log + f"\nĐã đóng gói: `{out_name}`", out_path
        return msg_log + "\nLỗi đóng gói IPA.", ""
    finally:
        shutil.rmtree(extract_dir, ignore_errors=True)


def _deep_scan_for_keys(extract_dir: str) -> str:
    results = []
    keywords = re.compile(r"(?i)(api[_-]?key|token|secret|license|passwd|password|auth|bearer|jwt)")
    url_pattern = re.compile(r"(https?://[^\s]+)")
    try:
        for root, _, files in os.walk(extract_dir):
            for file in files:
                filepath = os.path.join(root, file)
                try:
                    if os.path.getsize(filepath) > 15 * 1024 * 1024:
                        continue
                    with open(filepath, "rb") as f:
                        content = f.read()
                    strings_found = re.findall(rb"[ -~]{5,}", content)
                    matched = False
                    for s_bytes in strings_found:
                        s = s_bytes.decode("ascii", errors="ignore")
                        if s.startswith("_$s") or s.startswith("$s") or len(s) > 100:
                            continue
                        if keywords.search(s) or (url_pattern.search(s) and len(s) < 200):
                            if not any(ign in s for ign in ["NSBundle", "CFBundle", "com.apple", "UIApplication"]):
                                matched = True
                                break
                    if matched:
                        rel_path = os.path.relpath(filepath, extract_dir)
                        results.append(f"- `{rel_path}`")
                except Exception:
                    pass
    finally:
        shutil.rmtree(extract_dir, ignore_errors=True)

    if not results:
        return "Không tìm thấy file chứa keyword key/token/URL khớp."
    return "**File có chuỗi khớp từ khóa:**\n\n" + "\n".join(results)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    await update.message.reply_text(
        f"Xin chào *{update.effective_user.first_name}*.\n"
        "Gửi ảnh, video dài, link hoặc file `.ipa`/`.dylib` để phân tích.\n"
        "Dùng `/skills`, `/geo`, `/cf`, `/run` (admin), `/reset`.",
        parse_mode="Markdown",
    )


async def cmd_skills(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    keyboard = [
        [InlineKeyboardButton("Frida Script", callback_data="skill_frida")],
        [InlineKeyboardButton("Theos Tweak", callback_data="skill_theos")],
        [InlineKeyboardButton("LIEF Patch", callback_data="skill_lief")],
        [InlineKeyboardButton("Exploit / Anti-Debug", callback_data="skill_exploit")],
        [InlineKeyboardButton("Tắt chế độ", callback_data="skill_none")],
    ]
    await update.message.reply_text("*Chọn chế độ:*", reply_markup=InlineKeyboardMarkup(keyboard), parse_mode="Markdown")


async def skill_button(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_user:
        return
    await query.answer()
    user_id = update.effective_user.id
    data = query.data or ""
    if data == "skill_none":
        user_skills.pop(user_id, None)
        await query.edit_message_text("Đã tắt chế độ đặc biệt.")
        return
    skill_name = data.replace("skill_", "", 1)
    user_skills[user_id] = skill_name
    await query.edit_message_text(f"Đã bật chế độ *{skill_name.upper()}*.", parse_mode="Markdown")


async def reset(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    uid = update.effective_user.id
    clear_history_db(uid)
    user_skills.pop(uid, None)
    await update.message.reply_text("Đã xóa lịch sử hội thoại.")


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not msg.document or not update.effective_user:
        return
    doc = msg.document
    name = os.path.basename(doc.file_name or "file")
    user_id = update.effective_user.id
    if not name.endswith((".ipa", ".apk", ".zip", ".dylib")):
        await msg.reply_text("Chỉ hỗ trợ `.ipa`, `.apk`, `.zip`, `.dylib`.", parse_mode="Markdown")
        return

    msg_wait = await msg.reply_text(f"Đang tải `{name}`...", parse_mode="Markdown")
    try:
        f = await context.bot.get_file(doc.file_id)
        if f.file_size and f.file_size > MAX_TG_DOWNLOAD:
            await msg_wait.edit_text("File vượt quá giới hạn 50MB.")
            return
        filepath = os.path.join(UPLOAD_DIR, f"{user_id}_{name}")
        buf = io.BytesIO()
        await f.download_to_memory(buf)
        with open(filepath, "wb") as file_out:
            file_out.write(buf.getvalue())
        await asyncio.to_thread(_cleanup_upload_dir, MAX_UPLOAD_DIR_BYTES, filepath)
        user_files[user_id] = filepath
        save_message(user_id, "user", f"[File uploaded]: {name}")
        keyboard = [
            [InlineKeyboardButton("Auto Patch & Xuất IPA", callback_data="action_patch")],
            [InlineKeyboardButton("Quét tìm Key/URL", callback_data="action_scan")],
            [InlineKeyboardButton("Hủy", callback_data="action_cancel")],
        ]
        await msg_wait.edit_text(
            f"Đã nhận `{name}`. Chọn thao tác:",
            reply_markup=InlineKeyboardMarkup(keyboard),
            parse_mode="Markdown",
        )
    except Exception as e:
        await msg_wait.edit_text(f"Lỗi tải file: {e}")


async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_user or not query.message:
        return
    await query.answer()
    user_id = update.effective_user.id
    action = query.data
    filepath = user_files.get(user_id)

    if action == "action_cancel":
        if filepath and os.path.exists(filepath):
            os.remove(filepath)
        user_files.pop(user_id, None)
        await query.edit_message_text("Đã hủy.")
        return

    if not filepath or not os.path.exists(filepath):
        await query.edit_message_text("Không tìm thấy file trên server.")
        return

    if action == "action_patch":
        await query.edit_message_text("Đang patch binary và đóng gói IPA...")
        try:
            msg_log, out_path = await asyncio.to_thread(_auto_patch_and_repack, filepath)
            if not out_path:
                await _reply_md(query.message, msg_log)
                return
            await _edit_md(query.message, msg_log)
            with open(out_path, "rb") as f:
                await context.bot.send_document(
                    chat_id=query.message.chat_id,
                    document=f,
                    filename=os.path.basename(out_path),
                    caption="IPA đã xử lý.",
                )
        except Exception as e:
            await query.message.reply_text(f"Lỗi patch: {e}")

    elif action == "action_scan":
        await query.edit_message_text("Đang giải nén và quét...")
        try:
            extract_dir, _ = await asyncio.to_thread(_extract_ipa, filepath)
            if not extract_dir:
                await query.message.reply_text("Không giải nén được IPA.")
                return
            scan_result = await asyncio.to_thread(_deep_scan_for_keys, extract_dir)
            await _reply_md(query.message, scan_result)
        except Exception as e:
            await query.message.reply_text(f"Lỗi quét: {e}")


async def handle_media(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not update.effective_user:
        return
    user_id = update.effective_user.id
    raw_caption = (msg.caption or "").strip()
    need_vision = False
    note = raw_caption or "Phân tích media"
    image_urls: List[str] = []

    if msg.photo:
        data = await _tg_download(context, msg.photo[-1].file_id)
        if data:
            image_urls.append(_to_data_url(data, "image/jpeg"))
            need_vision = True
            note = f"{raw_caption}\n[1 ảnh]".strip()
    elif msg.video or msg.video_note or msg.animation:
        media = msg.video or msg.video_note or msg.animation
        data = await _tg_download(context, media.file_id)
        if data:
            dur_hint = getattr(media, "duration", None)
            frames, actual_dur = await asyncio.to_thread(_extract_video_frames, data, dur_hint)
            if frames:
                for fr in frames:
                    image_urls.append(_to_data_url(fr, "image/jpeg"))
                need_vision = True
                sec_str = f"{actual_dur:.0f}s" if actual_dur > 0 else f"{dur_hint or '?'}s"
                note = f"{raw_caption}\n[video dài {sec_str}, trích {len(frames)} frames]".strip()
            else:
                await msg.reply_text("Không trích được frame từ video (kiểm tra ffmpeg hoặc file video).")
                return

    if not need_vision or not image_urls:
        await msg.reply_text("Không tải được dữ liệu ảnh/video (có thể file lớn hơn 50MB).")
        return

    async with _lock(user_id):
        placeholder = await msg.reply_text("Đang đọc link & phân tích ảnh/video...")
        try:
            prompt_text = raw_caption or "Hãy phân tích chi tiết ảnh/video này (và nội dung link nếu có)."
            enriched_text = await _enrich_with_links(prompt_text)
            parts: List[Dict[str, Any]] = [{"type": "text", "text": enriched_text}]
            for url_img in image_urls:
                parts.append({"type": "image_url", "image_url": {"url": url_img}})

            final_prompt = BASE_SYSTEM_PROMPT + SKILL_PROMPTS.get(user_skills.get(user_id, ""), "")
            history = get_history(user_id, MAX_HISTORY)
            messages = [{"role": "system", "content": final_prompt}] + history + [{"role": "user", "content": parts}]
            _, _, reply = await call_with_fallback(messages, True, placeholder)
            save_message(user_id, "user", note)
            save_message(user_id, "assistant", reply)
            chunks = _split(reply)
            await _edit_md(placeholder, chunks[0])
            for c in chunks[1:]:
                await _reply_md(msg, c)
        except Exception as e:
            await _edit_md(placeholder, f"Lỗi: {e}")


async def chat_ai(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not msg.text or not update.effective_user:
        return
    user_id = update.effective_user.id
    prompt_text = msg.text.strip()

    async with _lock(user_id):
        placeholder = await msg.reply_text("Đang xử lý...")
        try:
            has_url = bool(URL_PATTERN.search(prompt_text))
            if has_url:
                await _edit_md(placeholder, "Đang mở và đọc link...")
            enriched = await _enrich_with_links(prompt_text)

            final_prompt = BASE_SYSTEM_PROMPT + SKILL_PROMPTS.get(user_skills.get(user_id, ""), "")
            history = get_history(user_id, MAX_HISTORY)
            messages = [{"role": "system", "content": final_prompt}] + history + [{"role": "user", "content": enriched}]

            _, _, reply = await call_with_fallback(messages, False, placeholder)
            save_message(user_id, "user", prompt_text)
            save_message(user_id, "assistant", reply)

            chunks = _split(reply)
            await _edit_md(placeholder, chunks[0])
            for c in chunks[1:]:
                await _reply_md(msg, c)
        except Exception as e:
            await _edit_md(placeholder, f"Lỗi: {e}")


async def cmd_geo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    if not context.args:
        await update.message.reply_text("Cú pháp: `/geo <địa điểm>`", parse_mode="Markdown")
        return
    query = " ".join(context.args).strip()
    wait_msg = await update.message.reply_text("Đang tra cứu Mapbox...")
    try:
        out = await call_mapbox_geocode(query)
        await _edit_md(wait_msg, out)
    except Exception as e:
        await _edit_md(wait_msg, f"Lỗi Mapbox: {e}")


async def cmd_cf(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message:
        return
    if not context.args:
        await update.message.reply_text("Cú pháp: `/cf <prompt>`", parse_mode="Markdown")
        return
    prompt = " ".join(context.args).strip()
    wait_msg = await update.message.reply_text("Đang gọi Cloudflare AI...")
    try:
        out = await call_cloudflare_ai(prompt)
        await _edit_md(wait_msg, out or "Không có phản hồi.")
    except Exception as e:
        await _edit_md(wait_msg, f"Lỗi Cloudflare AI: {e}")


async def cmd_run(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    user_id = update.effective_user.id
    if not ADMIN_IDS or user_id not in ADMIN_IDS:
        await update.message.reply_text("Bạn không có quyền sử dụng lệnh `/run`.", parse_mode="Markdown")
        return
    if not context.args:
        await update.message.reply_text("Cú pháp: `/run <lệnh_bash>`", parse_mode="Markdown")
        return
    cmd = " ".join(context.args)
    msg = await update.message.reply_text(f"Đang chạy:\n`{cmd}`", parse_mode="Markdown")
    try:
        res = await asyncio.to_thread(subprocess.run, cmd, shell=True, capture_output=True, text=True, timeout=60)
        out = (res.stdout.strip() + "\n" + res.stderr.strip()).strip() or "Lệnh hoàn tất (không có output)."
        chunks = _split(out, size=3500)
        await _edit_md(msg, f"**[OUTPUT]**\n```bash\n{chunks[0]}\n```")
        for c in chunks[1:]:
            await _reply_md(update.message, f"```bash\n{c}\n```")
        save_message(user_id, "user", f"[Run]: {cmd}")
        save_message(user_id, "assistant", f"[Output]: {out[:500]}")
    except Exception as e:
        await msg.edit_text(f"Lỗi chạy lệnh: {e}")


def main() -> None:
    if not BOT_TOKEN:
        raise SystemExit("Thiếu BOT_TOKEN")
    init_db()
    _cleanup_upload_dir()

    app = (
        Application.builder()
        .token(BOT_TOKEN)
        .connect_timeout(15)
        .read_timeout(60)
        .write_timeout(60)
        .pool_timeout(15)
        .build()
    )

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("skills", cmd_skills))
    app.add_handler(CommandHandler("geo", cmd_geo))
    app.add_handler(CommandHandler("cf", cmd_cf))
    app.add_handler(CommandHandler("reset", reset))
    app.add_handler(CommandHandler("run", cmd_run))
    app.add_handler(CallbackQueryHandler(skill_button, pattern="^skill_"))
    app.add_handler(CallbackQueryHandler(button_handler, pattern="^action_"))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.PHOTO | filters.VIDEO | filters.VIDEO_NOTE | filters.ANIMATION, handle_media))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))

    log.info("Bot đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()