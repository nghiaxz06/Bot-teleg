import asyncio
import base64
import inspect
import json
import logging
import os
import re
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import aiohttp

try:
    import config as user_config
except Exception:
    user_config = None

try:
    import db as user_db
except Exception:
    user_db = None

try:
    import llm as user_llm
except Exception:
    user_llm = None

try:
    import tools as user_tools
except Exception:
    user_tools = None

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("bot")


def cfg(name: str, default: Any = None) -> Any:
    if user_config is not None and hasattr(user_config, name):
        val = getattr(user_config, name)
        if val not in (None, ""):
            return val
    env_val = os.getenv(name)
    if env_val not in (None, ""):
        return env_val
    return default


BOT_TOKEN: str = str(cfg("BOT_TOKEN", "")).strip()
RAW_TG_API_SERVER: str = str(cfg("TG_API_SERVER", "https://api.telegram.org")).strip().rstrip("/")
DEFAULT_TG_API: str = "https://api.telegram.org"
DEFAULT_GEMINI_MODEL: str = "gemini-3.8-flash"

BASE_DATA_DIR = Path("/data") if Path("/data").exists() and os.access("/data", os.W_OK) else Path("./workspace")
UPLOAD_DIR = BASE_DATA_DIR / "uploads"
EXTRACT_DIR = BASE_DATA_DIR / "extracted"
DB_PATH = BASE_DATA_DIR / "bot_state.db"

UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
EXTRACT_DIR.mkdir(parents=True, exist_ok=True)

_raw_admins = cfg("ADMIN_IDS", cfg("ALLOWED_USERS", ""))
ADMIN_IDS: set[int] = set()
if isinstance(_raw_admins, (list, tuple, set)):
    ADMIN_IDS = {int(x) for x in _raw_admins if str(x).strip().isdigit()}
elif isinstance(_raw_admins, str) and _raw_admins.strip():
    ADMIN_IDS = {int(x.strip()) for x in _raw_admins.split(",") if x.strip().isdigit()}

PERSONAS: Dict[str, str] = {
    "coder": (
        "Bạn là chuyên gia Reverse Engineering iOS/Android (Mach-O, IPA, dylib, Theos, Smali, APK) "
        "và kỹ sư hệ thống. Trả lời trực diện, chính xác, ưu tiên lệnh thực thi và giải pháp kỹ thuật."
    ),
    "re": (
        "Bạn là chuyên gia dịch ngược nhị phân ARM64, phân tích offset, hex patch, hooking Logos/Substrate "
        "và kiểm tra bảo mật ứng dụng di động."
    ),
    "assistant": "Bạn là trợ lý AI thông minh, ngắn gọn và chính xác.",
}

CODE_EXTENSIONS = {
    ".py", ".x", ".xm", ".m", ".mm", ".h", ".c", ".cpp", ".hpp",
    ".swift", ".plist", ".json", ".xml", ".smali", ".sh", ".yaml",
    ".yml", ".txt", ".md", ".js", ".ts", ".strings", ".entitlements",
}

ACTIVE_API_SERVER: str = DEFAULT_TG_API
MAX_FILE_MB: int = 50
START_TIME: float = time.time()


def normalize_model_name(raw_model: str) -> str:
    m = (raw_model or "").strip()
    if not m or m in ("gemini-2.0-flash", "models/gemini-2.0-flash", "gemini-1.5-flash"):
        return DEFAULT_GEMINI_MODEL
    return m


# ==============================================================================
# 1. LỚP LƯU TRỮ TRẠNG THÁI & LỊCH SỬ
# ==============================================================================
class StateStore:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_sqlite()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_sqlite(self) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS chat_settings (
                    chat_id INTEGER PRIMARY KEY,
                    model TEXT DEFAULT '',
                    persona TEXT DEFAULT 'coder',
                    system_prompt TEXT DEFAULT '',
                    temperature REAL DEFAULT 0.4,
                    stream INTEGER DEFAULT 0,
                    active_file TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chat_id INTEGER NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    ts REAL NOT NULL
                )
                """
            )
            # Nâng cấp tự động các chat đang lưu model cũ gemini-2.0-flash
            conn.execute(
                "UPDATE chat_settings SET model = ? WHERE model IN ('', 'gemini-2.0-flash', 'models/gemini-2.0-flash')",
                (DEFAULT_GEMINI_MODEL,),
            )

    def get_settings(self, chat_id: int) -> Dict[str, Any]:
        env_default = normalize_model_name(str(cfg("MODEL", cfg("DEFAULT_MODEL", DEFAULT_GEMINI_MODEL))))
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM chat_settings WHERE chat_id = ?", (chat_id,)).fetchone()
            if not row:
                conn.execute(
                    "INSERT INTO chat_settings (chat_id, model, persona, system_prompt, temperature, stream, active_file) "
                    "VALUES (?, ?, 'coder', '', 0.4, 0, '')",
                    (chat_id, env_default),
                )
                return {
                    "chat_id": chat_id,
                    "model": env_default,
                    "persona": "coder",
                    "system_prompt": "",
                    "temperature": 0.4,
                    "stream": False,
                    "active_file": "",
                }
            current_model = normalize_model_name(row["model"] or env_default)
            return {
                "chat_id": row["chat_id"],
                "model": current_model,
                "persona": row["persona"] or "coder",
                "system_prompt": row["system_prompt"] or "",
                "temperature": float(row["temperature"] if row["temperature"] is not None else 0.4),
                "stream": bool(row["stream"]),
                "active_file": row["active_file"] or "",
            }

    def update_setting(self, chat_id: int, key: str, value: Any) -> None:
        self.get_settings(chat_id)
        if key not in {"model", "persona", "system_prompt", "temperature", "stream", "active_file"}:
            return
        if key == "stream":
            value = 1 if value else 0
        with self._conn() as conn:
            conn.execute(f"UPDATE chat_settings SET {key} = ? WHERE chat_id = ?", (value, chat_id))

    def add_message(self, chat_id: int, role: str, content: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO messages (chat_id, role, content, ts) VALUES (?, ?, ?, ?)",
                (chat_id, role, content, time.time()),
            )
        if user_db is not None and hasattr(user_db, "add_message"):
            try:
                user_db.add_message(chat_id, role, content)
            except Exception:
                pass

    def get_history(self, chat_id: int, limit: int = 20) -> List[Dict[str, str]]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT role, content FROM messages WHERE chat_id = ? ORDER BY id DESC LIMIT ?",
                (chat_id, limit),
            ).fetchall()
        return [{"role": r["role"], "content": r["content"]} for r in reversed(rows)]

    def clear_history(self, chat_id: int) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM messages WHERE chat_id = ?", (chat_id,))
        if user_db is not None and hasattr(user_db, "clear_history"):
            try:
                user_db.clear_history(chat_id)
            except Exception:
                pass


store = StateStore(DB_PATH)


# ==============================================================================
# 2. CHUẨN HÓA ĐƯỜNG DẪN & KẾT NỐI LOCAL BOT API (CỔNG 8081 + 8082)
# ==============================================================================
def normalize_tg_file_path(file_path: str, token: str) -> str:
    path = (file_path or "").strip()
    for marker in (f"/{token}/", f"/bot{token}/", f"{token}/", f"bot{token}/"):
        if marker in path:
            path = path.split(marker, 1)[1]
            break
    return path.lstrip("/")


async def detect_api_server(session: aiohttp.ClientSession) -> Tuple[str, int]:
    if not RAW_TG_API_SERVER or RAW_TG_API_SERVER == DEFAULT_TG_API:
        return DEFAULT_TG_API, 50

    test_url = f"{RAW_TG_API_SERVER}/bot{BOT_TOKEN}/getMe"
    for attempt in range(1, 4):
        try:
            async with session.get(test_url, timeout=aiohttp.ClientTimeout(total=6)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    if data.get("ok"):
                        logger.info("Kết nối Local Bot API thành công: %s (2000 MB)", RAW_TG_API_SERVER)
                        return RAW_TG_API_SERVER, 2000
                logger.warning("Local Bot API trả HTTP %s (lần %d/3)", resp.status, attempt)
        except Exception as exc:
            logger.warning("Local Bot API (%s) chưa phản hồi (%s) - lần %d/3", RAW_TG_API_SERVER, exc, attempt)
        await asyncio.sleep(2)

    logger.warning("Fallback về %s (giới hạn 50 MB)", DEFAULT_TG_API)
    return DEFAULT_TG_API, 50


# ==============================================================================
# 3. GIAO TIẾP TELEGRAM BOT API (TẢI & GỬI TỆP LỚN LÊN TỚI 2000 MB)
# ==============================================================================
async def tg_call(
    session: aiohttp.ClientSession,
    method: str,
    payload: Optional[Dict[str, Any]] = None,
    timeout_sec: int = 60,
) -> Dict[str, Any]:
    url = f"{ACTIVE_API_SERVER}/bot{BOT_TOKEN}/{method}"
    async with session.post(url, json=payload or {}, timeout=aiohttp.ClientTimeout(total=timeout_sec)) as resp:
        text = await resp.text()
        try:
            data = json.loads(text)
        except Exception:
            raise RuntimeError(f"Telegram {method} trả dữ liệu không hợp lệ (HTTP {resp.status}): {text[:200]}")
        if not data.get("ok"):
            raise RuntimeError(f"Telegram {method} lỗi: {data.get('description', resp.status)}")
        return data


async def send_text(
    session: aiohttp.ClientSession,
    chat_id: int,
    text: str,
    parse_mode: Optional[str] = None,
    reply_to_message_id: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    chunks = [text[i : i + 4000] for i in range(0, len(text), 4000)]
    last_msg = None
    for idx, chunk in enumerate(chunks):
        payload: Dict[str, Any] = {
            "chat_id": chat_id,
            "text": chunk,
            "disable_web_page_preview": True,
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if reply_to_message_id and idx == 0:
            payload["reply_to_message_id"] = reply_to_message_id
        try:
            res = await tg_call(session, "sendMessage", payload, timeout_sec=30)
            last_msg = res.get("result")
        except Exception as exc:
            if parse_mode:
                payload.pop("parse_mode", None)
                res = await tg_call(session, "sendMessage", payload, timeout_sec=30)
                last_msg = res.get("result")
            else:
                logger.error("Lỗi gửi tin nhắn: %s", exc)
    return last_msg


async def edit_text(
    session: aiohttp.ClientSession,
    chat_id: int,
    message_id: int,
    text: str,
) -> None:
    payload = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text[:4096],
        "disable_web_page_preview": True,
    }
    try:
        await tg_call(session, "editMessageText", payload, timeout_sec=20)
    except Exception:
        pass


async def send_chat_action(session: aiohttp.ClientSession, chat_id: int, action: str = "typing") -> None:
    try:
        await tg_call(session, "sendChatAction", {"chat_id": chat_id, "action": action}, timeout_sec=10)
    except Exception:
        pass


async def send_document(
    session: aiohttp.ClientSession,
    chat_id: int,
    file_path: Path,
    caption: str = "",
) -> None:
    url = f"{ACTIVE_API_SERVER}/bot{BOT_TOKEN}/sendDocument"
    form = aiohttp.FormData()
    form.add_field("chat_id", str(chat_id))
    if caption:
        form.add_field("caption", caption[:1024])
    with open(file_path, "rb") as f:
        form.add_field("document", f, filename=file_path.name, content_type="application/octet-stream")
        async with session.post(url, data=form, timeout=aiohttp.ClientTimeout(total=1200)) as resp:
            if resp.status != 200:
                body = await resp.text()
                raise RuntimeError(f"Gửi tệp thất bại (HTTP {resp.status}): {body[:250]}")


async def download_tg_file(
    session: aiohttp.ClientSession,
    file_id: str,
    dest_name: str,
) -> Path:
    info = await tg_call(session, "getFile", {"file_id": file_id}, timeout_sec=300)
    result = info.get("result", {})
    raw_file_path = result.get("file_path", "")
    if not raw_file_path:
        raise RuntimeError("Telegram không trả về file_path.")

    rel_path = normalize_tg_file_path(raw_file_path, BOT_TOKEN)
    candidate_urls: List[str] = []

    if ACTIVE_API_SERVER != DEFAULT_TG_API:
        file_server_base = re.sub(r":\d+$", ":8082", ACTIVE_API_SERVER)
        sub_path = (
            raw_file_path.split("/var/lib/telegram-bot-api/", 1)[1].lstrip("/")
            if "/var/lib/telegram-bot-api/" in raw_file_path
            else f"{BOT_TOKEN}/{rel_path}"
        )
        encoded_sub = "/".join(quote(part) for part in sub_path.split("/"))
        candidate_urls.append(f"{file_server_base}/{encoded_sub}")

    encoded_rel = "/".join(quote(part) for part in rel_path.split("/"))
    candidate_urls.append(f"{ACTIVE_API_SERVER}/file/bot{BOT_TOKEN}/{encoded_rel}")

    safe_name = os.path.basename(dest_name) or f"file_{int(time.time())}"
    dest_path = UPLOAD_DIR / safe_name

    last_err = "Không tải được tệp"
    for download_url in candidate_urls:
        logger.info("Đang tải tệp từ: %s", download_url)
        try:
            async with session.get(download_url, timeout=aiohttp.ClientTimeout(total=900)) as resp:
                if resp.status != 200:
                    err_body = await resp.text()
                    logger.warning("HTTP %s khi tải %s | raw_path=%s | body=%s", resp.status, download_url, raw_file_path, err_body[:200])
                    last_err = f"Tải file từ Telegram lỗi HTTP {resp.status}"
                    continue

                with open(dest_path, "wb") as f:
                    async for chunk in resp.content.iter_chunked(1024 * 1024):
                        f.write(chunk)
                return dest_path
        except Exception as exc:
            logger.warning("Lỗi kết nối %s: %s", download_url, exc)
            last_err = str(exc)

    raise RuntimeError(last_err)


# ==============================================================================
# 4. KẾT NỐI LLM ĐA NGUỒN (MẶC ĐỊNH GEMINI-3.8-FLASH)
# ==============================================================================
def _resolve_llm_credentials(model_name: str) -> Tuple[str, str, str]:
    base_url = str(cfg("LLM_BASE_URL", "")).strip().rstrip("/")
    api_key = str(cfg("LLM_API_KEY", "")).strip()
    model = normalize_model_name(model_name)

    if base_url and api_key:
        return base_url, api_key, model

    gemini_key = str(cfg("GEMINI_KEY", cfg("GEMINI_API_KEY", ""))).strip()
    sambanova_key = str(cfg("SAMBANOVA_KEY", "")).strip()
    openai_key = str(cfg("OPENAI_API_KEY", cfg("AI_API_KEY", cfg("AI_KEY", "")))).strip()
    deepseek_key = str(cfg("DEEPSEEK_KEY", "")).strip()

    if "gemini" in model.lower() and gemini_key:
        return "https://generativelanguage.googleapis.com/v1beta/openai", gemini_key, model

    if "deepseek" in model.lower():
        if deepseek_key:
            return "https://api.deepseek.com/v1", deepseek_key, model
        if sambanova_key:
            return "https://api.sambanova.ai/v1", sambanova_key, "DeepSeek-V3-0324"
        if gemini_key:
            return "https://generativelanguage.googleapis.com/v1beta/openai", gemini_key, DEFAULT_GEMINI_MODEL

    if gemini_key:
        return "https://generativelanguage.googleapis.com/v1beta/openai", gemini_key, DEFAULT_GEMINI_MODEL
    if sambanova_key:
        return "https://api.sambanova.ai/v1", sambanova_key, "Meta-Llama-3.3-70B-Instruct"
    if openai_key:
        return "https://api.openai.com/v1", openai_key, model

    return "", "", model


async def ask_llm(
    session: aiohttp.ClientSession,
    chat_id: int,
    user_text: str,
    image_b64: Optional[str] = None,
    image_mime: str = "image/jpeg",
) -> str:
    st = store.get_settings(chat_id)
    persona_prompt = PERSONAS.get(st["persona"], PERSONAS["coder"])
    sys_prompt = st["system_prompt"] or persona_prompt
    if st["active_file"]:
        sys_prompt += f"\n\n[Tệp đang nạp trong phiên làm việc: {st['active_file']}]"

    history = store.get_history(chat_id, limit=16)

    if user_llm is not None and not image_b64:
        for fn_name in ("chat", "ask", "generate", "complete"):
            fn = getattr(user_llm, fn_name, None)
            if callable(fn):
                try:
                    sig = inspect.signature(fn)
                    kwargs: Dict[str, Any] = {}
                    if "messages" in sig.parameters:
                        msgs = [{"role": "system", "content": sys_prompt}] + history + [{"role": "user", "content": user_text}]
                        kwargs["messages"] = msgs
                    if "prompt" in sig.parameters:
                        kwargs["prompt"] = user_text
                    if "system" in sig.parameters:
                        kwargs["system"] = sys_prompt
                    if "model" in sig.parameters:
                        kwargs["model"] = st["model"]
                    if "temperature" in sig.parameters:
                        kwargs["temperature"] = st["temperature"]

                    res = fn(**kwargs) if kwargs else fn(user_text)
                    if inspect.isawaitable(res):
                        res = await res
                    if isinstance(res, str) and res.strip() and "401" not in res and "404" not in res:
                        return res.strip()
                except Exception as exc:
                    logger.warning("llm.%s lỗi (%s), chuyển sang client dự phòng.", fn_name, exc)

    base_url, api_key, model = _resolve_llm_credentials(st["model"])
    if not base_url or not api_key:
        return "❌ Chưa cấu hình API Key AI hợp lệ (hãy kiểm tra `GEMINI_KEY` hoặc `LLM_API_KEY` trên Railway)."

    messages: List[Dict[str, Any]] = [{"role": "system", "content": sys_prompt}]
    for item in history:
        messages.append({"role": item["role"], "content": item["content"]})

    if image_b64:
        messages.append(
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": user_text or "Phân tích hình ảnh này."},
                    {"type": "image_url", "image_url": {"url": f"data:{image_mime};base64,{image_b64}"}},
                ],
            }
        )
    else:
        messages.append({"role": "user", "content": user_text})

    url = f"{base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": model,
        "messages": messages,
        "temperature": st["temperature"],
    }

    async with session.post(url, headers=headers, json=payload, timeout=aiohttp.ClientTimeout(total=120)) as resp:
        raw = await resp.text()
        if resp.status != 200:
            return f"❌ Lỗi AI (HTTP {resp.status} - model `{model}`): {raw[:300]}"
        data = json.loads(raw)
        return data["choices"][0]["message"]["content"].strip()


# ==============================================================================
# 5. BỘ CÔNG CỤ REVERSE ENGINEERING (/ipa, /apk, /run, /theos, /files, /sendfile)
# ==============================================================================
async def run_shell(cmd: str, cwd: Optional[Path] = None, timeout: int = 120) -> str:
    proc = await asyncio.create_subprocess_shell(
        cmd,
        cwd=str(cwd) if cwd else str(BASE_DATA_DIR),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        return f"⏱️ Lệnh quá thời gian ({timeout}s): {cmd}"
    text = out.decode("utf-8", errors="replace").strip()
    return text or f"(Đã chạy xong, exit code = {proc.returncode})"


async def handle_ipa_command(chat_id: int, args: str) -> Tuple[str, Optional[Path]]:
    """Trả về (thông_báo, đường_dẫn_file_cần_xuất_nếu_có)."""
    st = store.get_settings(chat_id)
    active = Path(st["active_file"]) if st["active_file"] else None
    parts = args.strip().split(maxsplit=1)
    sub = parts[0].lower() if parts else "ls"
    rest = parts[1].strip() if len(parts) > 1 else ""

    if user_tools is not None and hasattr(user_tools, "ipa_command"):
        try:
            res = user_tools.ipa_command(sub, rest, str(active) if active else "")
            if inspect.isawaitable(res):
                res = await res
            if res:
                return str(res), None
        except Exception as exc:
            logger.warning("tools.ipa_command lỗi: %s", exc)

    if not active or not active.exists():
        return "❌ Chưa có tệp `.ipa` nào được nạp. Hãy gửi tệp `.ipa` hoặc dùng `/loadfile <path>`.", None

    work_dir = EXTRACT_DIR / active.stem

    if sub == "unpack":
        if work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)
        work_dir.mkdir(parents=True, exist_ok=True)
        out = await run_shell(f'unzip -q -o "{active}" -d "{work_dir}"', timeout=240)
        return f"✅ Đã giải nén `{active.name}` vào `{work_dir}`\n{out}", None

    if sub == "ls":
        if not work_dir.exists():
            out = await run_shell(f'unzip -l "{active}" | head -n 45')
            return f"📦 Danh sách file bên trong `{active.name}`:\n{out}", None
        out = await run_shell(f'find "{work_dir}" -maxdepth 4')
        return f"📂 Cấu trúc thư mục `{work_dir.name}`:\n{out[:3500]}", None

    if sub == "grep":
        if not rest:
            return "Cú pháp: `/ipa grep <chuỗi_cần_tìm>`", None
        if not work_dir.exists():
            return "⚠️ Hãy chạy `/ipa unpack` trước khi grep.", None
        out = await run_shell(f'grep -rnI --binary-files=without-match -E "{rest}" "{work_dir}" | head -n 40')
        return f"🔍 Kết quả grep `{rest}`:\n{out[:3500]}", None

    if sub == "scan":
        if not work_dir.exists():
            await run_shell(f'unzip -q -o "{active}" -d "{work_dir}"', timeout=240)
        app_dirs = list((work_dir / "Payload").glob("*.app")) if (work_dir / "Payload").exists() else []
        if not app_dirs:
            return "❌ Không tìm thấy thư mục `Payload/*.app` bên trong IPA.", None
        app_dir = app_dirs[0]
        binary_name = app_dir.stem
        binary_path = app_dir / binary_name
        if not binary_path.exists():
            candidates = [p for p in app_dir.iterdir() if p.is_file() and os.access(p, os.X_OK)]
            binary_path = candidates[0] if candidates else binary_path
        file_info = await run_shell(f'file "{binary_path}"')
        frameworks = await run_shell(f'ls -la "{app_dir / "Frameworks"}" 2>/dev/null || echo "Không có thư mục Frameworks"')
        return (
            f"🧬 Kết quả quét `{active.name}`:\n"
            f"• App Bundle: `{app_dir.name}`\n"
            f"• Binary: `{binary_path.name}` ({round(binary_path.stat().st_size / (1024 * 1024), 2)} MB)\n"
            f"• Kiến trúc: {file_info}\n"
            f"• Frameworks:\n{frameworks[:2500]}",
            None,
        )

    if sub == "patch":
        if not rest or ":" not in rest:
            return "Cú pháp: `/ipa patch <offset_hex>:<bytes_hex>` (VD: `/ipa patch 0x104A20:1F2003D5`)", None
        if not work_dir.exists():
            return "⚠️ Hãy chạy `/ipa unpack` trước khi patch.", None
        app_dirs = list((work_dir / "Payload").glob("*.app"))
        if not app_dirs:
            return "❌ Không tìm thấy `Payload/*.app`.", None
        app_dir = app_dirs[0]
        binary_path = app_dir / app_dir.stem
        off_str, hex_str = rest.split(":", 1)
        offset = int(off_str.strip(), 16) if off_str.strip().lower().startswith("0x") else int(off_str.strip())
        patch_bytes = bytes.fromhex(hex_str.strip().replace(" ", ""))
        with open(binary_path, "r+b") as f:
            f.seek(offset)
            old_bytes = f.read(len(patch_bytes))
            f.seek(offset)
            f.write(patch_bytes)
        return (
            f"✅ Đã patch `{binary_path.name}` tại `0x{offset:X}`:\n"
            f"• Gốc: `{old_bytes.hex().upper()}`\n"
            f"• Mới: `{patch_bytes.hex().upper()}`\n"
            f"• Gõ `/ipa pack` để đóng gói và xuất tệp IPA về Telegram.",
            None,
        )

    if sub in ("pack", "export"):
        if not work_dir.exists() or not (work_dir / "Payload").exists():
            # Nếu chưa unpack thì kiểm tra xem active hiện tại có phải bản _patched.ipa sẵn không
            if active.name.endswith("_patched.ipa") and active.exists():
                return f"📦 Sẵn sàng xuất tệp `{active.name}` ({round(active.stat().st_size / (1024 * 1024), 2)} MB)...", active
            return "⚠️ Chưa có thư mục `Payload` đã giải nén để đóng gói. Hãy chạy `/ipa unpack` trước.", None
        base_stem = active.stem[:-8] if active.stem.endswith("_patched") else active.stem
        out_ipa = UPLOAD_DIR / f"{base_stem}_patched.ipa"
        if out_ipa.exists():
            out_ipa.unlink()
        out = await run_shell(f'zip -qr "{out_ipa}" Payload', cwd=work_dir, timeout=420)
        if not out_ipa.exists():
            return f"❌ Đóng gói IPA thất bại:\n{out}", None
        store.update_setting(chat_id, "active_file", str(out_ipa))
        size_mb = round(out_ipa.stat().st_size / (1024 * 1024), 2)
        return f"📦 Đã đóng gói xong `{out_ipa.name}` ({size_mb} MB), đang gửi về Telegram...", out_ipa

    if sub == "clean":
        if work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)
        return f"🧹 Đã dọn sạch thư mục giải nén của `{active.name}`.", None

    return "Lệnh hỗ trợ: `/ipa unpack | ls | grep | scan | patch | pack | clean`", None


async def handle_apk_command(chat_id: int, args: str) -> Tuple[str, Optional[Path]]:
    st = store.get_settings(chat_id)
    active = Path(st["active_file"]) if st["active_file"] else None
    if user_tools is not None and hasattr(user_tools, "apk_command"):
        try:
            res = user_tools.apk_command(args, str(active) if active else "")
            if inspect.isawaitable(res):
                res = await res
            if res:
                return str(res), None
        except Exception as exc:
            logger.warning("tools.apk_command lỗi: %s", exc)

    if not active or not active.exists():
        return "❌ Chưa có tệp `.apk` nào được nạp. Hãy gửi tệp `.apk` hoặc dùng `/loadfile <path>`.", None

    sub = args.strip().split()[0].lower() if args.strip() else "decode"
    out_dir = EXTRACT_DIR / f"{active.stem}_apk"
    if sub == "decode":
        out = await run_shell(f'apktool d -f "{active}" -o "{out_dir}"', timeout=240)
        return f"✅ Kết quả decode `{active.name}`:\n{out[:3500]}", None
    if sub in ("build", "pack"):
        out_apk = UPLOAD_DIR / f"{active.stem}_mod.apk"
        out = await run_shell(f'apktool b "{out_dir}" -o "{out_apk}"', timeout=240)
        if out_apk.exists():
            store.update_setting(chat_id, "active_file", str(out_apk))
            return f"📦 Đã build xong `{out_apk.name}`, đang gửi về Telegram...", out_apk
        return f"📦 Kết quả build APK:\n{out[:3500]}", None
    return "Cú pháp: `/apk decode` hoặc `/apk build`", None


def format_help_text(chat_id: int) -> str:
    return (
        "🤖 *Bot AI & Reverse Engineering*\n"
        "@nghiaxz_dev_bot\n\n"
        "💬 Nhắn tin trực tiếp hoặc gửi kèm file `.ipa` / `.apk` / `.zip` / `.dylib` để mổ, quét key và patch tự động.\n"
        "🖼 Gửi ảnh để phân tích UI/lỗi. 📎 Gửi file code `.py/.x/.m/.plist/.json` để đọc trực tiếp.\n\n"
        "*Lệnh:*\n"
        "/help — bảng lệnh này\n"
        "/ipa — unpack / ls / grep / scan / patch / pack / clean\n"
        "/apk — decode & build APK Android\n"
        "/files — xem tệp đang lưu | /loadfile <tên> | /sendfile <tên>\n"
        "/agent <mục_tiêu> — chạy Agent tự động chuỗi tool\n"
        "/theos — môi trường giả lập Theos | /run <cmd> — chạy bash\n"
        "/clear — xoá bộ nhớ | /history 20 | /export\n"
        "/model `gemini-3.8-flash` — đổi model | /models — danh sách model\n"
        "/persona `coder` — đổi tính cách | /system <prompt>\n"
        "/temperature 0.4 | /stream off | /stats | /ping | /id\n\n"
        f"Chat id của bạn: `{chat_id}`"
    )


# ==============================================================================
# 6. BỘ XỬ LÝ TIN NHẮN & TỆP ĐÍNH KÈM
# ==============================================================================
async def process_update(session: aiohttp.ClientSession, update: Dict[str, Any]) -> None:
    msg = update.get("message") or update.get("edited_message")
    if not msg:
        return

    chat = msg.get("chat", {})
    chat_id = int(chat.get("id", 0))
    msg_id = int(msg.get("message_id", 0))
    if not chat_id:
        return

    if ADMIN_IDS and chat_id not in ADMIN_IDS:
        await send_text(session, chat_id, f"⛔ Bạn không có quyền truy cập bot này (ID: `{chat_id}`).", parse_mode="Markdown")
        return

    text: str = (msg.get("text") or msg.get("caption") or "").strip()
    document = msg.get("document")
    photos = msg.get("photo")

    if document:
        file_id = document["file_id"]
        file_name = document.get("file_name") or f"file_{int(time.time())}"
        file_size = int(document.get("file_size") or 0)
        size_mb = round(file_size / (1024 * 1024), 2)

        if size_mb > MAX_FILE_MB:
            await send_text(
                session,
                chat_id,
                f"❌ Tệp `{file_name}` ({size_mb} MB) vượt giới hạn hiện tại ({MAX_FILE_MB} MB).",
                reply_to_message_id=msg_id,
            )
            return

        status_msg = await send_text(
            session,
            chat_id,
            f"⏳ Đang kéo `{file_name}` ({size_mb} MB) qua Local Bot API (cổng 8082)...",
            reply_to_message_id=msg_id,
        )
        try:
            saved_path = await download_tg_file(session, file_id, file_name)
            store.update_setting(chat_id, "active_file", str(saved_path))
            ext = saved_path.suffix.lower()

            if ext in CODE_EXTENSIONS and saved_path.stat().st_size <= 512 * 1024:
                code_content = saved_path.read_text(encoding="utf-8", errors="replace")
                if status_msg:
                    await edit_text(session, chat_id, status_msg["message_id"], f"✅ Đã nạp tệp mã nguồn `{file_name}` ({size_mb} MB).")
                prompt = (
                    f"{text or 'Hãy phân tích chi tiết tệp mã nguồn này, chỉ ra lỗi hoặc điểm đáng chú ý.'}\n\n"
                    f"--- FILE: {file_name} ---\n{code_content[:12000]}"
                )
                await send_chat_action(session, chat_id, "typing")
                reply = await ask_llm(session, chat_id, prompt)
                store.add_message(chat_id, "user", f"[Gửi file {file_name}] {text}")
                store.add_message(chat_id, "assistant", reply)
                await send_text(session, chat_id, reply, reply_to_message_id=msg_id)
                return

            done_text = (
                f"✅ Đã tải xong `{file_name}` ({size_mb} MB)\n"
                f"• Đường dẫn: `{saved_path}`\n"
                f"• Gợi ý: Dùng `/ipa scan` (hoặc `/ipa unpack` / `/apk decode`) để bắt đầu phân tích."
            )
            if status_msg:
                await edit_text(session, chat_id, status_msg["message_id"], done_text)
            else:
                await send_text(session, chat_id, done_text, reply_to_message_id=msg_id)

            if text:
                await send_chat_action(session, chat_id, "typing")
                reply = await ask_llm(session, chat_id, f"[File vừa tải: {saved_path}] {text}")
                store.add_message(chat_id, "user", f"[Gửi file {file_name}] {text}")
                store.add_message(chat_id, "assistant", reply)
                await send_text(session, chat_id, reply, reply_to_message_id=msg_id)
        except Exception as exc:
            err_msg = f"❌ Lỗi tải tệp {file_name}: {exc}"
            if status_msg:
                await edit_text(session, chat_id, status_msg["message_id"], err_msg)
            else:
                await send_text(session, chat_id, err_msg, reply_to_message_id=msg_id)
        return

    if photos:
        best_photo = photos[-1]
        await send_chat_action(session, chat_id, "typing")
        try:
            img_path = await download_tg_file(session, best_photo["file_id"], f"photo_{int(time.time())}.jpg")
            img_b64 = base64.b64encode(img_path.read_bytes()).decode("ascii")
            reply = await ask_llm(session, chat_id, text or "Phân tích ảnh chụp màn hình này và chỉ ra nguyên nhân/cách xử lý.", image_b64=img_b64)
            store.add_message(chat_id, "user", f"[Gửi ảnh] {text}")
            store.add_message(chat_id, "assistant", reply)
            await send_text(session, chat_id, reply, reply_to_message_id=msg_id)
        except Exception as exc:
            await send_text(session, chat_id, f"❌ Lỗi xử lý ảnh: {exc}", reply_to_message_id=msg_id)
        return

    if not text:
        return

    if text.startswith("/"):
        cmd_parts = text.split(maxsplit=1)
        cmd = cmd_parts[0].split("@")[0].lower()
        arg = cmd_parts[1].strip() if len(cmd_parts) > 1 else ""

        if cmd in ("/start", "/help"):
            await send_text(session, chat_id, format_help_text(chat_id), parse_mode="Markdown")
            return

        if cmd == "/id":
            await send_text(session, chat_id, f"Chat id của bạn: `{chat_id}`", parse_mode="Markdown")
            return

        if cmd == "/ping":
            t0 = time.perf_counter()
            m = await send_text(session, chat_id, "🏓 Pong...")
            dt = round((time.perf_counter() - t0) * 1000)
            if m:
                await edit_text(session, chat_id, m["message_id"], f"🏓 Pong! Độ trễ: {dt} ms")
            return

        if cmd == "/stats":
            st = store.get_settings(chat_id)
            uptime_s = int(time.time() - START_TIME)
            hours, rem = divmod(uptime_s, 3600)
            mins, secs = divmod(rem, 60)
            files_count = len(list(UPLOAD_DIR.glob("*")))
            stats_msg = (
                "📊 Thống kê hệ thống:\n"
                f"• Trạng thái: Online ({hours}h {mins}m {secs}s)\n"
                f"• Bot API Server: {ACTIVE_API_SERVER}\n"
                f"• API limit: {MAX_FILE_MB} MB\n"
                f"• Model hiện tại: {st['model']}\n"
                f"• Persona: {st['persona']} | Temp: {st['temperature']}\n"
                f"• Tệp đang nạp: {st['active_file'] or '(Chưa chọn)'}\n"
                f"• Tổng tệp đã lưu: {files_count}"
            )
            await send_text(session, chat_id, stats_msg)
            return

        if cmd == "/ipa":
            await send_chat_action(session, chat_id, "typing")
            res_text, file_to_send = await handle_ipa_command(chat_id, arg)
            await send_text(session, chat_id, res_text, reply_to_message_id=msg_id)
            if file_to_send and file_to_send.exists():
                await send_chat_action(session, chat_id, "upload_document")
                size_mb = round(file_to_send.stat().st_size / (1024 * 1024), 2)
                try:
                    await send_document(session, chat_id, file_to_send, caption=f"📦 {file_to_send.name} ({size_mb} MB)")
                except Exception as exc:
                    await send_text(session, chat_id, f"❌ Lỗi khi đẩy file IPA lên Telegram: {exc}")
            return

        if cmd == "/apk":
            await send_chat_action(session, chat_id, "typing")
            res_text, file_to_send = await handle_apk_command(chat_id, arg)
            await send_text(session, chat_id, res_text, reply_to_message_id=msg_id)
            if file_to_send and file_to_send.exists():
                await send_chat_action(session, chat_id, "upload_document")
                size_mb = round(file_to_send.stat().st_size / (1024 * 1024), 2)
                try:
                    await send_document(session, chat_id, file_to_send, caption=f"📦 {file_to_send.name} ({size_mb} MB)")
                except Exception as exc:
                    await send_text(session, chat_id, f"❌ Lỗi khi đẩy file APK lên Telegram: {exc}")
            return

        if cmd == "/files":
            files = sorted(UPLOAD_DIR.glob("*"), key=lambda p: p.stat().st_mtime, reverse=True)
            if not files:
                await send_text(session, chat_id, "📂 Thư mục lưu trữ đang trống.")
                return
            lines = ["📂 Danh sách tệp đang lưu (dùng `/loadfile <tên>` để nạp hoặc `/sendfile <tên>` để xuất về máy):"]
            for idx, f in enumerate(files[:25], 1):
                sz = round(f.stat().st_size / (1024 * 1024), 2)
                lines.append(f"{idx}. `{f.name}` ({sz} MB)")
            await send_text(session, chat_id, "\n".join(lines), parse_mode="Markdown")
            return

        if cmd == "/loadfile":
            if not arg:
                await send_text(session, chat_id, "Cú pháp: `/loadfile <tên_hoặc_đường_dẫn>`", parse_mode="Markdown")
                return
            candidate = Path(arg) if Path(arg).exists() else (UPLOAD_DIR / arg)
            if not candidate.exists():
                await send_text(session, chat_id, f"❌ Không tìm thấy tệp: `{arg}`", parse_mode="Markdown")
                return
            store.update_setting(chat_id, "active_file", str(candidate.resolve()))
            await send_text(session, chat_id, f"✅ Đã nạp tệp làm việc: `{candidate.resolve()}`", parse_mode="Markdown")
            return

        if cmd in ("/sendfile", "/getfile"):
            st = store.get_settings(chat_id)
            target = (
                Path(arg)
                if (arg and Path(arg).exists())
                else (UPLOAD_DIR / arg if arg else (Path(st["active_file"]) if st["active_file"] else None))
            )
            if not target or not target.exists():
                await send_text(
                    session,
                    chat_id,
                    "❌ Không tìm thấy tệp để xuất. Dùng `/files` để xem tên tệp rồi gõ `/sendfile <tên_file>`.",
                    parse_mode="Markdown",
                )
                return
            size_mb = round(target.stat().st_size / (1024 * 1024), 2)
            status = await send_text(session, chat_id, f"📤 Đang gửi `{target.name}` ({size_mb} MB) về Telegram...")
            await send_chat_action(session, chat_id, "upload_document")
            try:
                await send_document(session, chat_id, target, caption=f"📦 {target.name} ({size_mb} MB)")
                if status:
                    await edit_text(session, chat_id, status["message_id"], f"✅ Đã gửi xong `{target.name}` ({size_mb} MB).")
            except Exception as exc:
                await send_text(session, chat_id, f"❌ Lỗi gửi tệp: {exc}")
            return

        if cmd == "/run":
            if not arg:
                await send_text(session, chat_id, "Cú pháp: `/run <lệnh_bash>`", parse_mode="Markdown")
                return
            await send_chat_action(session, chat_id, "typing")
            out = await run_shell(arg)
            await send_text(session, chat_id, f"$ {arg}\n\n{out[:3800]}", reply_to_message_id=msg_id)
            return

        if cmd == "/theos":
            theos_dir = os.getenv("THEOS", "/opt/theos")
            info = await run_shell(f'ls -la "{theos_dir}" 2>/dev/null || echo "Chưa cài THEOS tại {theos_dir}"')
            await send_text(session, chat_id, f"🛠 Môi trường Theos ({theos_dir}):\n{info[:3500]}")
            return

        if cmd == "/agent":
            if not arg:
                await send_text(session, chat_id, "Cú pháp: `/agent <mục_tiêu_cần_xử_lý>`", parse_mode="Markdown")
                return
            await send_chat_action(session, chat_id, "typing")
            agent_prompt = (
                f"Chế độ Agent tự động. Mục tiêu: {arg}\n"
                "Hãy lập kế hoạch từng bước, đưa ra lệnh kiểm tra/patch cụ thể cho tệp đang nạp."
            )
            reply = await ask_llm(session, chat_id, agent_prompt)
            store.add_message(chat_id, "user", text)
            store.add_message(chat_id, "assistant", reply)
            await send_text(session, chat_id, reply, reply_to_message_id=msg_id)
            return

        if cmd == "/clear":
            store.clear_history(chat_id)
            await send_text(session, chat_id, "🧹 Đã xoá toàn bộ bộ nhớ hội thoại.")
            return

        if cmd == "/history":
            limit = int(arg) if arg.isdigit() else 20
            hist = store.get_history(chat_id, limit=min(limit, 50))
            if not hist:
                await send_text(session, chat_id, "📭 Lịch sử hội thoại trống.")
                return
            lines = [f"🕘 {len(hist)} tin nhắn gần nhất:"]
            for h in hist:
                tag = "👤" if h["role"] == "user" else "🤖"
                lines.append(f"{tag} {h['content'][:160]}")
            await send_text(session, chat_id, "\n".join(lines)[:4000])
            return

        if cmd == "/export":
            hist = store.get_history(chat_id, limit=200)
            export_path = BASE_DATA_DIR / f"history_{chat_id}_{int(time.time())}.json"
            export_path.write_text(json.dumps(hist, ensure_ascii=False, indent=2), encoding="utf-8")
            await send_document(session, chat_id, export_path, caption="📄 Lịch sử hội thoại đã xuất.")
            return

        if cmd == "/model":
            if not arg:
                st = store.get_settings(chat_id)
                await send_text(session, chat_id, f"Model hiện tại: `{st['model']}`\nĐổi bằng: `/model gemini-3.8-flash`", parse_mode="Markdown")
                return
            store.update_setting(chat_id, "model", arg)
            await send_text(session, chat_id, f"✅ Đã đổi model sang `{arg}`", parse_mode="Markdown")
            return

        if cmd == "/models":
            models_list = (
                "📋 Danh sách model gợi ý:\n"
                "• `gemini-3.8-flash` (mặc định mới nhất, hỗ trợ ảnh)\n"
                "• `gemini-2.5-pro` (suy luận sâu)\n"
                "• `DeepSeek-V3-0324` (qua SambaNova/DeepSeek)\n"
                "• `Meta-Llama-3.3-70B-Instruct`\n"
                "• `deepseek-chat`"
            )
            await send_text(session, chat_id, models_list, parse_mode="Markdown")
            return

        if cmd == "/persona":
            if not arg or arg.lower() not in PERSONAS:
                await send_text(session, chat_id, f"Persona hiện có: `{', '.join(PERSONAS.keys())}`", parse_mode="Markdown")
                return
            store.update_setting(chat_id, "persona", arg.lower())
            await send_text(session, chat_id, f"✅ Đã đổi tính cách sang `{arg.lower()}`", parse_mode="Markdown")
            return

        if cmd == "/system":
            store.update_setting(chat_id, "system_prompt", arg)
            await send_text(session, chat_id, "✅ Đã cập nhật System Prompt tùy chỉnh.")
            return

        if cmd == "/temperature":
            try:
                val = max(0.0, min(2.0, float(arg)))
                store.update_setting(chat_id, "temperature", val)
                await send_text(session, chat_id, f"✅ Đã đặt temperature = `{val}`", parse_mode="Markdown")
            except ValueError:
                await send_text(session, chat_id, "Cú pháp: `/temperature 0.4`", parse_mode="Markdown")
            return

        if cmd == "/stream":
            val = arg.lower() in ("on", "1", "true", "yes")
            store.update_setting(chat_id, "stream", val)
            await send_text(session, chat_id, f"✅ Đã đặt stream = `{'on' if val else 'off'}`", parse_mode="Markdown")
            return

    # 4. Tự động xuất file nếu người dùng nhắn yêu cầu xuất file IPA/APK bằng tiếng Việt
    lower_text = text.lower()
    if any(k in lower_text for k in ("xuất file ipa", "xuat file ipa", "gửi file ipa", "gui file ipa", "xuất ipa", "xuat ipa")):
        await send_chat_action(session, chat_id, "typing")
        res_text, file_to_send = await handle_ipa_command(chat_id, "pack")
        await send_text(session, chat_id, res_text, reply_to_message_id=msg_id)
        if file_to_send and file_to_send.exists():
            await send_chat_action(session, chat_id, "upload_document")
            size_mb = round(file_to_send.stat().st_size / (1024 * 1024), 2)
            try:
                await send_document(session, chat_id, file_to_send, caption=f"📦 {file_to_send.name} ({size_mb} MB)")
            except Exception as exc:
                await send_text(session, chat_id, f"❌ Lỗi khi đẩy file IPA lên Telegram: {exc}")
        return

    # 5. Nhắn tin hội thoại thông thường với AI
    await send_chat_action(session, chat_id, "typing")
    reply = await ask_llm(session, chat_id, text)
    store.add_message(chat_id, "user", text)
    store.add_message(chat_id, "assistant", reply)
    await send_text(session, chat_id, reply, reply_to_message_id=msg_id)


# ==============================================================================
# 7. VÒNG LẶP POLLING CHÍNH & ENTRYPOINT CHO main.py
# ==============================================================================
async def run_bot() -> None:
    global ACTIVE_API_SERVER, MAX_FILE_MB

    if not BOT_TOKEN:
        raise RuntimeError("Thiếu biến môi trường BOT_TOKEN!")

    connector = aiohttp.TCPConnector(limit=20, force_close=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        ACTIVE_API_SERVER, MAX_FILE_MB = await detect_api_server(session)

        try:
            await tg_call(session, "deleteWebhook", {"drop_pending_updates": False}, timeout_sec=15)
        except Exception as exc:
            logger.warning("Không xóa được webhook: %s", exc)

        offset = 0
        logger.info("Bot sẵn sàng nhận lệnh tại %s (Giới hạn: %d MB)", ACTIVE_API_SERVER, MAX_FILE_MB)

        while True:
            try:
                data = await tg_call(
                    session,
                    "getUpdates",
                    {"offset": offset, "timeout": 30, "allowed_updates": ["message", "edited_message"]},
                    timeout_sec=45,
                )
                for upd in data.get("result", []):
                    offset = max(offset, int(upd["update_id"]) + 1)
                    asyncio.create_task(process_update(session, upd))
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.error("Lỗi polling getUpdates: %s", exc)
                await asyncio.sleep(3)


async def start_bot() -> None:
    await run_bot()


async def run() -> None:
    await run_bot()


def main() -> None:
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        loop.create_task(run_bot())
    else:
        asyncio.run(run_bot())


if __name__ == "__main__":
    main() 