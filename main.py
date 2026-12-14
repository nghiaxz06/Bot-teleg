import asyncio
import base64
import io
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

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

from coding_learner import CodingLearner
from ipa_tools import (
    auto_patch_and_repack,
    cleanup_ipa_artifacts,
    cleanup_upload_dir,
    deep_scan_for_keys,
    enforce_disk_budget,
    extract_ipa,
    get_ipa_workspace_dir,
    inspect_any_file_or_archive,
    inspect_ipa_structure,
    list_workspace_files,
    pack_workspace_to_ipa,
    patch_workspace_hex_or_file,
    remove_path_safe,
    search_in_workspace,
    unpack_ipa_workspace,
)
from live_ui import LiveStatusCard
from macho_patch import (
    find_checks,
    patch_func_return,
    gen_frida_script,
    gen_logos_hooks,
)
from smali_patch import crack_apk as crack_apk_smali, scan_decoded as scan_apk_decoded
from memory_tools import BotMemoryStore, extract_explicit_memory_phrases
from theos_sim import TheosTerminalSimulator

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
log = logging.getLogger("mani")

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
TG_API_SERVER = (os.getenv("TG_API_SERVER") or os.getenv("BOT_API_URL") or "").strip()
ACTIVE_TG_API_SERVER = ""

CUSTOM_AI_BASE = os.getenv(
    "CUSTOM_AI_BASE", "https://compiled-muscles-titten-lecture.trycloudflare.com/v1"
).strip()
CUSTOM_AI_KEY = os.getenv(
    "CUSTOM_AI_KEY", "8c49198baac140658e5ea708b8b41a2898ff"
).strip()
GROQ_KEY = os.getenv("GROQ_KEY", "").strip()
GEMINI_KEY = os.getenv("GEMINI_KEY", "").strip()
DEEPSEEK_KEY = os.getenv("DEEPSEEK_KEY", "").strip()
SAMBANOVA_KEY = os.getenv("SAMBANOVA_KEY", "").strip()
CLOUDCODE_KEY = os.getenv("CLOUDCODE_KEY", "").strip()
MAPBOX_KEY = os.getenv("MAPBOX_KEY", "").strip()
CLOUDFLARE_KEY = os.getenv("CLOUDFLARE_KEY", "").strip()
CLOUDFLARE_ACCOUNT_ID = os.getenv("CLOUDFLARE_ACCOUNT_ID", "").strip()
CLOUDFLARE_AI_MODEL = os.getenv("CLOUDFLARE_AI_MODEL", "@cf/meta/llama-3.1-8b-instruct").strip()

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()
MACOS_REPO = os.getenv("MACOS_REPO", "").strip()
MACOS_WORKFLOW = os.getenv("MACOS_WORKFLOW", "macos_build.yml").strip()
MACOS_REF = os.getenv("MACOS_REF", "main").strip()

OWNER_ID = 5817201591


def _parse_admin_ids(raw: str) -> Set[int]:
    ids: Set[int] = {OWNER_ID}
    for part in raw.split(","):
        item = part.strip()
        if item.isdigit():
            ids.add(int(item))
    return ids


ADMIN_IDS: Set[int] = _parse_admin_ids(os.getenv("ADMIN_IDS", ""))
OWNER_USERNAME = os.getenv("OWNER_USERNAME", "Nguyen_Van_Nghia").strip().lstrip("@").lower()


def _is_owner(user: Any) -> bool:
    if not user:
        return False
    uid = getattr(user, "id", None)
    if uid is not None and int(uid) == OWNER_ID:
        return True
    uname = (getattr(user, "username", None) or "").strip().lstrip("@").lower()
    return bool(OWNER_USERNAME and uname == OWNER_USERNAME)


def _is_admin(user: Any) -> bool:
    if not user:
        return False
    uid = getattr(user, "id", None)
    if uid is not None and int(uid) in ADMIN_IDS:
        return True
    return _is_owner(user)


async def _ensure_admin(update: Update, reply_deny: bool = False) -> bool:
    user = update.effective_user
    if _is_admin(user):
        return True
    if reply_deny and update.message:
        await update.message.reply_text("Bot chỉ hoạt động với admin.")
    return False


PROVIDERS: List[Dict[str, Any]] = [
    {
        "name": "custom_bypass",
        "base": CUSTOM_AI_BASE,
        "key": CUSTOM_AI_KEY,
        "text": ["deepseek-v4.1-flash", "hy4flash-free"],
        "vision": ["deepseek-v4.1-flash", "hy4flash-free"],
        "max_tokens": 3500,
        "timeout": 30.0,
    },
    {
        "name": "groq",
        "base": "https://api.groq.com/openai/v1",
        "key": GROQ_KEY,
        "text": [
            os.getenv("GROQ_TEXT_MODEL", "openai/gpt-oss-120b").strip(),
            "openai/gpt-oss-20b",
            "qwen/qwen3-32b",
            "llama-3.1-8b-instant",
        ],
        "vision": [],
        "max_tokens": 3500,
        "timeout": 20.0,
    },
    {
        "name": "sambanova",
        "base": "https://api.sambanova.ai/v1",
        "key": SAMBANOVA_KEY,
        "text": [os.getenv("SAMBANOVA_TEXT_MODEL", "Meta-Llama-3.3-70B-Instruct").strip()],
        "vision": [],
        "max_tokens": 3500,
        "timeout": 25.0,
    },
    {
        "name": "deepseek",
        "base": "https://api.deepseek.com",
        "key": DEEPSEEK_KEY,
        "text": [os.getenv("DEEPSEEK_TEXT_MODEL", "deepseek-chat").strip()],
        "vision": [],
        "max_tokens": 3500,
        "timeout": 25.0,
    },
    {
        "name": "gemini",
        "base": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "key": GEMINI_KEY,
        "text": [
            os.getenv("GEMINI_TEXT_MODEL", "gemini-3.8-flash").strip(),
            "gemini-3.5-flash-lite",
            "gemini-4-hydrogen",
        ],
        "vision": [
            os.getenv("GEMINI_VISION_MODEL", "gemini-3.8-flash").strip(),
            "gemini-3.5-flash-lite",
            "gemini-4-hydrogen",
        ],
        "max_tokens": 3500,
        "timeout": 35.0,
    },
]
PROVIDERS = [p for p in PROVIDERS if p.get("key") and p.get("base")]

MAX_TG_DOWNLOAD = 50 * 1024 * 1024
MAX_UPLOAD_DIR_MB = max(50, int(os.getenv("MAX_UPLOAD_DIR_MB", "450")))
MAX_UPLOAD_DIR_BYTES = MAX_UPLOAD_DIR_MB * 1024 * 1024
MAX_HISTORY = 6
MAX_REPLY_CHARS = 3800
MODEL_COOLDOWN_SEC = 120.0
MAX_AGENT_STEPS = 100
MAX_DUPLICATE_TOOL_CALLS = 2
URL_PATTERN = re.compile(r"https?://[^\s<>\"')\]]+")

SUPPORTED_DOC_EXTS = (
    ".ipa",
    ".apk",
    ".zip",
    ".dylib",
    ".deb",
    ".3105",
    ".plist",
    ".json",
    ".txt",
    ".log",
    ".py",
    ".x",
    ".xm",
    ".m",
    ".mm",
    ".h",
    ".c",
    ".cpp",
    ".sh",
)

DATA_DIR = os.getenv("DATA_DIR", "/data")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
OUTPUT_DIR = os.path.join(DATA_DIR, "output")
DB_PATH = os.path.join(DATA_DIR, "history.db")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

memory_store = BotMemoryStore(DB_PATH)
coding_learner = CodingLearner(DB_PATH)
theos_sim = TheosTerminalSimulator(DATA_DIR)

BASE_SYSTEM_PROMPT = (
    "Bạn là trợ lý kỹ thuật của anh Nghĩa trên Telegram. "
    "Trả lời tự nhiên, ngắn gọn, đi thẳng vào vấn đề, không lan man hay lặp lại ý cũ nếu người dùng đã chuyển ý. "
    "Không tự bịa thẻ tool call kiểu <|DSML|...>. "
    "Không dùng heading kiểu # hoặc ##; chỉ dùng **in đậm** và ```code``` khi cần."
)

AGENT_SYSTEM_PROMPT = """Bạn là Autonomous Engineering Agent của anh Nghĩa trên server Telegram.
Bạn có thể thực thi công cụ THẬT trên file đang chọn, workspace và môi trường macOS runner để mổ file, phân tích, chỉnh sửa, build và đóng gói lại `.ipa` / `.dylib`.

Ở MỖI BƯỚC, bạn PHẢI trả về DUY NHẤT 1 JSON object hợp lệ (không thêm văn bản ngoài JSON, không dùng <|DSML|>):
1) Khi cần chạy tool:
{"thought": "lý do ngắn gọn", "tool": "<tên_tool>", "args": { ... }}

2) Khi đã hoàn tất nhiệm vụ và sẵn sàng báo cáo cho anh Nghĩa:
{"thought": "đã xong", "final": "tóm tắt ngắn gọn kết quả đã làm"}

Danh sách tool hợp lệ:
- "unpack": Giải nén file đang chọn vào workspace. args: {}
- "list_files": Liệt kê file trong workspace. args: {"ext": ".dylib hoặc rỗng"}
- "search_text": Tìm chuỗi ASCII trong workspace. args: {"keyword": "từ khóa"}
- "read_file": Đọc nội dung text/hex preview 1 file trong workspace. args: {"rel_path": "đường dẫn tương đối", "mode": "text|hex"}
- "write_text_file": Ghi đè nội dung text vào 1 file trong workspace. args: {"rel_path": "đường dẫn tương đối", "content": "nội dung mới"}
- "patch_hex": Thay thế chuỗi hex trên file binary/dylib trong workspace. args: {"rel_path": "đường dẫn tương đối", "old_hex": "...", "new_hex": "..."}
- "auto_patch_ipa": Giải nén, tự động patch các hàm kiểm tra license/vip trên Mach-O ARM64 bằng LIEF và đóng gói lại `.ipa`. args: {"keywords": ["isvip", "checklicense"]}
- "auto_crack_apk": Crack APK Android: decode smali → tìm & patch hàm isVip/isPremium/checkLicense → build → zipalign → ký lại. args: {"keywords": ["isvip"], "value": 1, "scan_only": false}
- "scan_macho": Quét Mach-O (iOS) tìm hàm check license thật qua string → xref → disasm, in candidate + sinh Frida script. args: {"keywords": ["isvip"]}
- "pack_ipa": Đóng gói workspace hiện tại thành file `.ipa` mới để gửi cho anh Nghĩa. args: {}
- "macos_build": Kích hoạt workflow build trên môi trường macOS (GitHub Actions macOS runner). args: {"target": "dylib|ipa|ios-tweak", "note": "ghi chú build"}
- "shell": Chạy lệnh bash ngắn trong thư mục workspace (tối đa 30s). args: {"cmd": "lệnh bash"}
"""

SKILL_PROMPTS = {
    "frida": "\n[MODE]: Trả lời gọn, viết snippet Frida JavaScript hook sát yêu cầu.",
    "theos": "\n[MODE]: Trả lời gọn, viết code Theos/Logos, Makefile và control chuẩn xác.",
    "lief": "\n[MODE]: Trả lời gọn, viết script Python dùng LIEF phân tích/patch Mach-O.",
    "exploit": "\n[MODE]: Trả lời gọn, phân tích bảo vệ binary, anti-debug và luồng kiểm tra.",
}

_http_client: Optional[httpx.AsyncClient] = None
_clients: Dict[str, AsyncOpenAI] = {}
_cooldown_until: Dict[Tuple[str, str], float] = {}
user_locks: Dict[int, asyncio.Lock] = {}
user_skills: Dict[int, str] = {}
user_files: Dict[int, str] = {}
user_files_list: Dict[int, List[str]] = {}
active_live_cards: Dict[int, LiveStatusCard] = {}


def _check_tg_api_server(url: str) -> bool:
    if not url:
        return False
    try:
        r = requests.get(url.rstrip("/"), timeout=3)
        return r.status_code < 500
    except Exception as e:
        log.warning("TG_API_SERVER (%s) chưa phản hồi (%s)", url, e)
        return False


def _get_http_client() -> httpx.AsyncClient:
    global _http_client
    if _http_client is None or _http_client.is_closed:
        limits = httpx.Limits(max_connections=100, max_keepalive_connections=30, keepalive_expiry=30.0)
        _http_client = httpx.AsyncClient(limits=limits, timeout=25.0)
    return _http_client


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


def _register_user_file(user_id: int, filepath: str, max_keep: int = 5) -> List[str]:
    items = [p for p in user_files_list.get(user_id, []) if p != filepath and os.path.exists(p)]
    items.append(filepath)
    while len(items) > max_keep:
        old = items.pop(0)
        if old != user_files.get(user_id):
            cleanup_ipa_artifacts(old, keep_workspaces=False)
            remove_path_safe(old)
    user_files_list[user_id] = items
    user_files[user_id] = filepath
    return items


async def _cleanup_after_ipa_job(
    source_ipa: str,
    output_ipa: str = "",
    keep_output: bool = False,
    protected: Optional[Iterable[str]] = None,
) -> None:
    await asyncio.to_thread(cleanup_ipa_artifacts, source_ipa, keep_workspaces=False)
    if output_ipa and not keep_output:
        await asyncio.to_thread(remove_path_safe, output_ipa)

    keep_set: List[str] = [p for p in (protected or []) if p]
    if output_ipa and keep_output:
        keep_set.append(output_ipa)
    await asyncio.to_thread(enforce_disk_budget, UPLOAD_DIR, MAX_UPLOAD_DIR_BYTES, keep_set)
    await asyncio.to_thread(enforce_disk_budget, OUTPUT_DIR, MAX_UPLOAD_DIR_BYTES, [])


def _clean_tg_markdown(text: str) -> str:
    cleaned = re.sub(r"<\|\s*DSML\s*\|.*?<\|\s*/\s*DSML\s*\|>", "", text or "", flags=re.DOTALL)
    cleaned = re.sub(r"^\s*---+\s*$", "", cleaned, flags=re.MULTILINE)
    cleaned = re.sub(r"^\s*#{1,6}\s*(.+)$", r"**\1**", cleaned, flags=re.MULTILINE)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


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
    snippet = _clean_tg_markdown(text)[:4000]
    try:
        await msg_obj.edit_text(snippet, parse_mode="Markdown")
    except Exception:
        try:
            await msg_obj.edit_text(snippet)
        except Exception as e:
            log.debug("edit_text failed: %s", e)


async def _reply_md(msg_obj: Any, text: str) -> None:
    for chunk in _split(_clean_tg_markdown(text)):
        try:
            await msg_obj.reply_text(chunk, parse_mode="Markdown")
        except Exception:
            await msg_obj.reply_text(chunk)


def _is_on_cooldown(pname: str, model: str) -> bool:
    exp = _cooldown_until.get((pname, model))
    if not exp:
        return False
    if time.monotonic() >= exp:
        _cooldown_until.pop((pname, model), None)
        return False
    return True


def _set_cooldown(pname: str, model: str, sec: float = MODEL_COOLDOWN_SEC) -> None:
    _cooldown_until[(pname, model)] = time.monotonic() + sec


def _macos_env_summary() -> str:
    configured = bool(GITHUB_TOKEN and MACOS_REPO)
    return (
        f"**Trạng thái môi trường macOS:**\n"
        f"- Runner backend: GitHub Actions (`macos-latest` / `macos-14`)\n"
        f"- Repo: `{MACOS_REPO or 'Chưa cấu hình MACOS_REPO'}`\n"
        f"- Workflow: `{MACOS_WORKFLOW}` | Ref: `{MACOS_REF}`\n"
        f"- GITHUB_TOKEN: `{'Đã cấu hình' if GITHUB_TOKEN else 'Thiếu'}`\n"
        f"- Sẵn sàng trigger build thật: `{'Có' if configured else 'Chưa (cần thêm GITHUB_TOKEN & MACOS_REPO trên Railway)'}`"
    )


def _trigger_macos_workflow_sync(target: str = "dylib", note: str = "") -> str:
    if not GITHUB_TOKEN or not MACOS_REPO:
        return (
            "Chưa đủ biến môi trường macOS (`GITHUB_TOKEN`, `MACOS_REPO`) trên Railway để kích hoạt runner macOS thật. "
            "Anh có thể thêm 2 biến này trên Railway và tạo workflow `.github/workflows/" + MACOS_WORKFLOW + "`."
        )
    url = f"https://api.github.com/repos/{MACOS_REPO}/actions/workflows/{MACOS_WORKFLOW}/dispatches"
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    payload = {
        "ref": MACOS_REF,
        "inputs": {
            "target": target,
            "note": note[:200],
        },
    }
    try:
        res = requests.post(url, headers=headers, json=payload, timeout=15)
        if res.status_code in (200, 201, 204):
            return f"Đã gửi lệnh chạy workflow macOS (`{MACOS_WORKFLOW}`, target=`{target}`) trên `{MACOS_REPO}`."
        return f"Lỗi gọi GitHub Actions macOS ({res.status_code}): {res.text[:250]}"
    except Exception as e:
        return f"Lỗi kết nối GitHub Actions macOS: {e}"


def _list_macos_runs_sync(limit: int = 5) -> str:
    if not GITHUB_TOKEN or not MACOS_REPO:
        return _macos_env_summary()
    url = f"https://api.github.com/repos/{MACOS_REPO}/actions/runs?per_page={limit}"
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
    }
    try:
        res = requests.get(url, headers=headers, timeout=15)
        if res.status_code != 200:
            return f"Không lấy được danh sách run macOS ({res.status_code}): {res.text[:200]}"
        runs = (res.json() or {}).get("workflow_runs") or []
        if not runs:
            return "Chưa có lần chạy workflow macOS nào."
        lines = [f"**Các lần chạy macOS gần nhất (`{MACOS_REPO}`):**\n"]
        for r in runs:
            lines.append(
                f"- #{r.get('run_number')} `{r.get('name')}`: status=`{r.get('status')}`, conclusion=`{r.get('conclusion')}`"
            )
        return "\n".join(lines)
    except Exception as e:
        return f"Lỗi đọc run macOS: {e}"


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


async def _complete_once_json(messages: list) -> str:
    if not PROVIDERS:
        raise RuntimeError("Chưa cấu hình provider AI nào.")
    errors: List[str] = []
    for provider in PROVIDERS:
        pname = provider["name"]
        models = [m for m in (provider.get("text") or []) if m]
        for model in models:
            if _is_on_cooldown(pname, model):
                continue
            try:
                client = _client(provider)
                per_timeout = float(provider.get("timeout", 25.0))
                resp = await asyncio.wait_for(
                    client.chat.completions.create(
                        model=model,
                        messages=messages,
                        stream=False,
                        temperature=0.2,
                        max_tokens=3500,
                    ),
                    timeout=per_timeout,
                )
                content = (resp.choices[0].message.content or "").strip()
                if content:
                    return content
            except Exception as e:
                err_str = str(e)
                errors.append(f"{pname}/{model}: {err_str[:120]}")
                lower = err_str.lower()
                if any(k in lower for k in ("decommissioned", "not found", "404")):
                    _set_cooldown(pname, model, 3600.0)
                elif any(k in lower for k in ("quota", "rate limit", "429", "insufficient balance", "402")):
                    _set_cooldown(pname, model, 180.0)
                else:
                    _set_cooldown(pname, model, 30.0)
    raise RuntimeError("Agent không gọi được model nào: " + " | ".join(errors[-3:]))


async def call_with_fallback(messages: list, need_vision: bool, placeholder: Any) -> Tuple[str, str, str]:
    if not PROVIDERS:
        raise RuntimeError("Chưa cấu hình provider AI nào.")

    errors: List[str] = []
    for provider in PROVIDERS:
        pname = provider["name"]
        models = [m for m in (provider.get("vision") if need_vision else provider.get("text") or []) if m]
        if not models:
            continue

        for model in models:
            if _is_on_cooldown(pname, model):
                continue
            try:
                text = await _stream_once(provider, model, messages, placeholder)
                if text:
                    return pname, model, text
            except Exception as e:
                err_str = str(e)
                log.warning("Provider %s/%s failed: %s", pname, model, err_str)
                errors.append(f"{pname}/{model}: {err_str[:140]}")
                lower = err_str.lower()
                if any(k in lower for k in ("decommissioned", "not found", "404")):
                    _set_cooldown(pname, model, 3600.0)
                elif any(k in lower for k in ("quota", "rate limit", "429", "insufficient balance", "402")):
                    _set_cooldown(pname, model, 180.0)
                else:
                    _set_cooldown(pname, model, 30.0)

    detail = " | ".join(errors[-3:])
    raise RuntimeError(
        f"Tất cả provider đều lỗi hoặc hết quota. {detail}" if detail else "Tất cả provider đều lỗi hoặc hết quota."
    )


def _extract_json_obj(raw: str) -> Optional[Dict[str, Any]]:
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", (raw or "").strip(), flags=re.IGNORECASE)
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass
    match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
    if match:
        try:
            obj = json.loads(match.group(0))
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
    return None


def _exec_agent_tool_sync(
    user_id: int,
    tool_name: str,
    args: Dict[str, Any],
    produced_files: List[str],
) -> str:
    fp = user_files.get(user_id)

    if tool_name == "unpack":
        if not fp or not os.path.exists(fp):
            return "Lỗi: Chưa có tệp nào đang chọn. Hãy gửi file `.ipa`/`.zip` hoặc dùng `/loadfile`."
        _, info = unpack_ipa_workspace(fp)
        return info

    if tool_name == "list_files":
        if not fp or not os.path.exists(fp):
            return "Lỗi: Chưa có tệp nào đang chọn."
        return list_workspace_files(fp, str(args.get("ext", "")))

    if tool_name == "search_text":
        if not fp or not os.path.exists(fp):
            return "Lỗi: Chưa có tệp nào đang chọn."
        return search_in_workspace(fp, str(args.get("keyword", "")))

    if tool_name == "read_file":
        if not fp or not os.path.exists(fp):
            return "Lỗi: Chưa có tệp nào đang chọn."
        ws_dir = get_ipa_workspace_dir(fp)
        if not os.path.isdir(ws_dir):
            unpack_ipa_workspace(fp)
        rel = str(args.get("rel_path", "")).lstrip("/\\")
        target = os.path.abspath(os.path.join(ws_dir, rel))
        if not target.startswith(os.path.abspath(ws_dir) + os.sep) or not os.path.isfile(target):
            return f"Lỗi: Không tìm thấy `{rel}` trong workspace."
        mode = str(args.get("mode", "text")).lower()
        with open(target, "rb") as fh:
            blob = fh.read(6000)
        if mode == "hex":
            return f"Hex đầu file `{rel}` ({len(blob)} bytes):\n{blob[:512].hex()}"
        return blob.decode("utf-8", errors="replace")[:4500]

    if tool_name == "write_text_file":
        if not fp or not os.path.exists(fp):
            return "Lỗi: Chưa có tệp nào đang chọn."
        ws_dir = get_ipa_workspace_dir(fp)
        if not os.path.isdir(ws_dir):
            unpack_ipa_workspace(fp)
        rel = str(args.get("rel_path", "")).lstrip("/\\")
        target = os.path.abspath(os.path.join(ws_dir, rel))
        if not target.startswith(os.path.abspath(ws_dir) + os.sep):
            return "Lỗi: Đường dẫn ngoài workspace."
        os.makedirs(os.path.dirname(target), exist_ok=True)
        content = str(args.get("content", ""))
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(content)
        return f"Đã ghi `{len(content)}` ký tự vào `{rel}`."

    if tool_name == "patch_hex":
        if not fp or not os.path.exists(fp):
            return "Lỗi: Chưa có tệp nào đang chọn."
        return patch_workspace_hex_or_file(
            fp,
            str(args.get("rel_path", "")),
            str(args.get("old_hex", "")),
            str(args.get("new_hex", "")),
        )

    if tool_name == "auto_patch_ipa":
        if not fp or not os.path.exists(fp) or not fp.lower().endswith(".ipa"):
            return "Lỗi: Cần tệp `.ipa` hợp lệ để auto_patch_ipa."
        kws = args.get("keywords")
        kw_list = [str(k) for k in kws] if isinstance(kws, list) and kws else None
        msg_log, out_path = auto_patch_and_repack(
            fp, OUTPUT_DIR, MAX_UPLOAD_DIR_BYTES, MAX_UPLOAD_DIR_MB, keywords=kw_list
        )
        if out_path and os.path.exists(out_path):
            produced_files.append(out_path)
        return msg_log

    if tool_name == "auto_crack_apk":
        if not fp or not os.path.exists(fp) or not fp.lower().endswith(".apk"):
            return "Lỗi: Cần tệp `.apk` hợp lệ để auto_crack_apk."
        kws = args.get("keywords")
        kw_list = [str(k) for k in kws] if isinstance(kws, list) and kws else None
        try:
            val = int(args.get("value", 1))
        except Exception:
            val = 1
        ok_a, msg_a, out_apk = crack_apk_smali(
            fp, OUTPUT_DIR, keywords=kw_list, value=val,
            scan_only=bool(args.get("scan_only", False)),
        )
        if ok_a and out_apk and os.path.exists(out_apk):
            produced_files.append(out_apk)
        return msg_a

    if tool_name == "scan_macho":
        if not fp or not os.path.exists(fp):
            return "Lỗi: Chưa có tệp nào đang chọn."
        ws_dir = get_ipa_workspace_dir(fp)
        targets = []
        scan_roots = [r for r in (ws_dir, os.path.dirname(fp) or UPLOAD_DIR, UPLOAD_DIR) if r]

        def _is_macho(p: str) -> bool:
            try:
                with open(p, "rb") as fh:
                    return fh.read(4) in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
            except Exception:
                return False

        if os.path.isfile(fp) and _is_macho(fp):
            targets.append(fp)
        seen = set(targets)
        for root_dir in scan_roots:
            if not os.path.isdir(root_dir):
                continue
            for root, _, files in os.walk(root_dir):
                for fn in files:
                    if fn.lower().endswith((".dylib", ".so")) or not os.path.splitext(fn)[1]:
                        p = os.path.join(root, fn)
                        if p in seen:
                            continue
                        if _is_macho(p):
                            targets.append(p)
                            seen.add(p)
                if len(targets) >= 6:
                    break
        if not targets:
            return "Không tìm thấy binary Mach-O trong workspace."
        kws = args.get("keywords")
        kw_list = [str(k) for k in kws] if isinstance(kws, list) and kws else None
        chunks = []
        for t in targets[:4]:
            cands, lg = find_checks(t, kw_list)
            chunks.append(f"**{os.path.basename(t)}**\n{lg[:1200]}")
            if cands:
                chunks.append("Frida:\n```js\n" + gen_frida_script(cands[:4])[:1200] + "\n```")
        return "\n".join(chunks)[:3500]

    if tool_name == "pack_ipa":
        if not fp or not os.path.exists(fp):
            return "Lỗi: Chưa có tệp nào đang chọn."
        ok, info, out_path = pack_workspace_to_ipa(fp, OUTPUT_DIR, MAX_UPLOAD_DIR_BYTES)
        if ok and out_path and os.path.exists(out_path):
            produced_files.append(out_path)
        return info

    if tool_name == "macos_build":
        return _trigger_macos_workflow_sync(
            target=str(args.get("target", "dylib")),
            note=str(args.get("note", "")),
        )

    if tool_name == "shell":
        cmd = str(args.get("cmd", "")).strip()
        if not cmd:
            return "Lỗi: Lệnh bash rỗng."
        work_cwd = get_ipa_workspace_dir(fp) if (fp and os.path.isdir(get_ipa_workspace_dir(fp))) else UPLOAD_DIR
        res = subprocess.run(cmd, shell=True, cwd=work_cwd, capture_output=True, text=True, timeout=30)
        out = (res.stdout.strip() + "\n" + res.stderr.strip()).strip() or "(không có output)"
        return out[:3500]

    return f"Tool `{tool_name}` không tồn tại."


def _tool_signature(tool_name: str, args: Dict[str, Any]) -> str:
    try:
        norm_args = json.dumps(args or {}, sort_keys=True, ensure_ascii=False)
    except Exception:
        norm_args = str(args)
    return f"{tool_name}:{norm_args}"


async def run_agent_task(
    user_id: int,
    goal: str,
    card: LiveStatusCard,
) -> Tuple[str, List[str]]:
    active_live_cards[user_id] = card
    try:
        active_fp = user_files.get(user_id)
        file_hint = (
            f"Tệp đang chọn của user: `{os.path.basename(active_fp)}` (đường dẫn: `{active_fp}`)"
            if active_fp and os.path.exists(active_fp)
            else "Hiện user chưa chọn tệp nào."
        )
        macos_hint = f"macOS runner configured: {bool(GITHUB_TOKEN and MACOS_REPO)} (repo={MACOS_REPO or 'none'})"
        mem_ctx = await asyncio.to_thread(
            memory_store.build_memory_context,
            user_id,
            os.path.basename(active_fp) if active_fp else None,
        )
        sys_msg = (
            AGENT_SYSTEM_PROMPT
            + "\n- Khi người dùng yêu cầu xuất, sửa hoặc đóng gói file `.ipa`, hãy thực hiện thao tác rồi gọi `pack_ipa` hoặc `auto_patch_ipa` trước khi trả về `final`."
            + f"\n\n[TRẠNG THÁI HIỆN TẠI]: {file_hint} | {macos_hint}"
        )
        if mem_ctx:
            sys_msg += f"\n\n{mem_ctx}"

        agent_messages: List[Dict[str, Any]] = [
            {"role": "system", "content": sys_msg},
            {"role": "user", "content": goal},
        ]
        produced_files: List[str] = []
        trace_lines: List[str] = []
        repeat_counts: Dict[str, int] = {}

        for step in range(1, MAX_AGENT_STEPS + 1):
            if card.cancelled:
                await card.update(step=step, state="Đã dừng", force=True)
                return f"**Agent đã dừng ở bước {step}/{MAX_AGENT_STEPS}.**", produced_files

            await card.update(step=step, state="Đang suy nghĩ", detail=f"Phân tích bước {step}/{MAX_AGENT_STEPS}")
            raw_resp = await _complete_once_json(agent_messages)
            if card.cancelled:
                await card.update(step=step, state="Đã dừng", force=True)
                return f"**Agent đã dừng ở bước {step}/{MAX_AGENT_STEPS}.**", produced_files

            parsed = _extract_json_obj(raw_resp)
            if not parsed:
                clean_fallback = _clean_tg_markdown(raw_resp)
                await card.update(step=step, state="Hoàn tất", done=True, force=True)
                return clean_fallback or "Agent kết thúc.", produced_files

            if "final" in parsed:
                final_text = _clean_tg_markdown(str(parsed.get("final", "")))
                await card.update(step=step, state="Hoàn tất", log_line="Hoàn tất nhiệm vụ", done=True, force=True)
                if trace_lines:
                    summary_steps = "\n".join(trace_lines)
                    return f"**Các bước Agent đã thực thi:**\n{summary_steps}\n\n**Kết quả:**\n{final_text}", produced_files
                return final_text, produced_files

            tool_name = str(parsed.get("tool", "")).strip()
            args = parsed.get("args") if isinstance(parsed.get("args"), dict) else {}
            thought = str(parsed.get("thought", "")).strip()

            sig = _tool_signature(tool_name, args)
            repeat_counts[sig] = repeat_counts.get(sig, 0) + 1
            if repeat_counts[sig] > MAX_DUPLICATE_TOOL_CALLS:
                stop_reason = f"Dừng sớm do lặp lại `{tool_name}` với cùng tham số quá {MAX_DUPLICATE_TOOL_CALLS} lần."
                trace_lines.append(f"{step}. [loop-guard] {stop_reason}")
                await card.update(
                    step=step,
                    state="Dừng chống lặp",
                    detail=stop_reason,
                    log_line=stop_reason[:95],
                    done=True,
                    force=True,
                )
                return f"**Các bước Agent đã thực thi:**\n" + "\n".join(trace_lines) + f"\n\n**Kết quả:**\n{stop_reason}", produced_files

            await card.update(
                step=step,
                state=f"Chạy {tool_name}",
                detail=thought,
                log_line=f"B{step} [{tool_name}] {thought[:70]}",
                force=True,
            )
            tool_out = await asyncio.to_thread(_exec_agent_tool_sync, user_id, tool_name, args, produced_files)
            first_line = tool_out.splitlines()[0][:95] if tool_out else "ok"
            trace_lines.append(f"{step}. `{tool_name}` -> {first_line}")
            await card.update(step=step, log_line=f"↳ {first_line}")

            agent_messages.append({"role": "assistant", "content": raw_resp})
            agent_messages.append(
                {
                    "role": "user",
                    "content": f"[OBSERVATION từ `{tool_name}`]:\n{tool_out}\n\nHãy quyết định bước tiếp theo hoặc trả về `final`.",
                }
            )

        await card.update(step=MAX_AGENT_STEPS, state="Đạt giới hạn bước", done=True, force=True)
        summary_steps = "\n".join(trace_lines)
        return f"**Agent đã đạt giới hạn {MAX_AGENT_STEPS} bước:**\n{summary_steps}", produced_files
    finally:
        active_live_cards.pop(user_id, None)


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
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
            )
        }
        res = requests.get(url, headers=headers, timeout=12, allow_redirects=True)
        if res.status_code == 200 and res.text:
            soup = BeautifulSoup(res.text, "html.parser")
            title = soup.title.string.strip() if soup.title and soup.title.string else ""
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
            f
            for f in tree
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


async def _build_user_messages(
    user_id: int,
    base_sys: str,
    user_content: Any,
    raw_text: str = "",
    user: Any = None,
) -> List[Dict[str, Any]]:
    for phrase in extract_explicit_memory_phrases(raw_text):
        await asyncio.to_thread(memory_store.add_memory, user_id, phrase, "auto")

    owner_ctx = ""
    if _is_owner(user):
        owner_ctx = (
            f"[DANH TÍNH NGƯỜI DÙNG]: Đây là anh Nghĩa (@Nguyen_Van_Nghia, ID {OWNER_ID}) — "
            "chủ nhân và người tạo ra bot, có toàn quyền quản trị (admin)."
        )

    app_key = os.path.basename(user_files[user_id]) if user_files.get(user_id) else None
    mem_ctx = await asyncio.to_thread(memory_store.build_memory_context, user_id, app_key)
    coding_ctx = await asyncio.to_thread(coding_learner.build_coding_prompt_context, user_id)
    theos_ctx = await asyncio.to_thread(theos_sim.summarize_workspace, user_id)
    extra_parts = [p for p in (owner_ctx, mem_ctx, coding_ctx, theos_ctx) if p]
    sys_prompt = base_sys + ("\n\n" + "\n\n".join(extra_parts) if extra_parts else "")
    history = await asyncio.to_thread(memory_store.get_history, user_id, MAX_HISTORY)
    return [{"role": "system", "content": sys_prompt}] + history + [{"role": "user", "content": user_content}]


async def _fallback_brain_answer(
    user_id: int,
    raw_query: str,
    ipa_context: str = "",
) -> str:
    mems = await asyncio.to_thread(memory_store.list_memories, user_id, 20)
    app_key = os.path.basename(user_files[user_id]) if user_files.get(user_id) else ""
    app_notes = await asyncio.to_thread(memory_store.get_app_notes, user_id, app_key, 6) if app_key else []
    hist = await asyncio.to_thread(memory_store.get_history, user_id, MAX_HISTORY)
    return await asyncio.to_thread(
        coding_learner.build_offline_brain_reply,
        user_id,
        raw_query,
        mems,
        app_notes,
        hist,
        ipa_context,
    )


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


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    if not await _ensure_admin(update, reply_deny=True):
        return
    limit_mb = MAX_TG_DOWNLOAD // (1024 * 1024)
    api_mode = f"Local (`{ACTIVE_TG_API_SERVER}`)" if ACTIVE_TG_API_SERVER else "Mặc định (`api.telegram.org`)"
    await update.message.reply_text(
        f"Xin chào *{update.effective_user.first_name}* (Chủ nhân / Admin).\n"
        f"Bot API: {api_mode} | Giới hạn nhận file: `{limit_mb} MB` | Budget disk: `{MAX_UPLOAD_DIR_MB} MB`.\n"
        "Lệnh: `/agent`, `/macos`, `/ipa`, `/apk`, `/files`, `/loadfile`, `/skills`, `/remember`, `/memories`, `/forget`, `/coding_ctx`, `/theos`, `/geo`, `/cf`, `/clear_dead`, `/run`, `/reset`.",
        parse_mode="Markdown",
    )


async def cmd_loadfile(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    if not context.args:
        await update.message.reply_text("Cú pháp: `/loadfile <đường_dẫn_file_trên_server>`", parse_mode="Markdown")
        return
    uid = update.effective_user.id
    target_fp = " ".join(context.args).strip()
    if not os.path.isfile(target_fp):
        await update.message.reply_text(f"Không tìm thấy file: `{target_fp}`", parse_mode="Markdown")
        return
    await asyncio.to_thread(enforce_disk_budget, UPLOAD_DIR, MAX_UPLOAD_DIR_BYTES, [target_fp])
    kept = _register_user_file(uid, target_fp)
    sz_mb = os.path.getsize(target_fp) / (1024 * 1024)
    await update.message.reply_text(
        f"Đã chọn `{os.path.basename(target_fp)}` (`{sz_mb:.1f} MB`, giữ `{len(kept)}` tệp).",
        parse_mode="Markdown",
    )


async def cmd_macos(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    args = context.args or []
    sub = args[0].lower() if args else "status"

    if sub == "status":
        await _reply_md(update.message, _macos_env_summary())
    elif sub == "runs":
        out = await asyncio.to_thread(_list_macos_runs_sync)
        await _reply_md(update.message, out)
    elif sub == "build":
        target = args[1] if len(args) > 1 else "dylib"
        note = " ".join(args[2:]) if len(args) > 2 else ""
        wait_msg = await update.message.reply_text(f"Đang gửi lệnh build macOS (`{target}`)...")
        out = await asyncio.to_thread(_trigger_macos_workflow_sync, target, note)
        await _edit_md(wait_msg, out)
    else:
        await update.message.reply_text(
            "**Lệnh môi trường macOS:**\n"
            "- `/macos status` — kiểm tra cấu hình macOS runner\n"
            "- `/macos runs` — xem các lần chạy workflow macOS gần nhất\n"
            "- `/macos build [dylib|ipa|ios-tweak] [ghi_chú]` — kích hoạt build trên macOS runner",
            parse_mode="Markdown",
        )


async def cmd_agent(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    if not context.args:
        await update.message.reply_text(
            "Cú pháp: `/agent <mục_tiêu>`\n"
            "Ví dụ: `/agent mổ file đang chọn, tìm chỗ check key/license, sửa rồi đóng gói lại ipa xuất cho anh`",
            parse_mode="Markdown",
        )
        return
    uid = update.effective_user.id
    goal = " ".join(context.args).strip()
    async with _lock(uid):
        status_msg = await update.message.reply_text("⏳ Đang khởi tạo Agent...")
        card = LiveStatusCard(status_msg, "Agent Pipeline", total_steps=MAX_AGENT_STEPS)
        await card.update(step=0, state="Đang khởi chạy", log_line=f"Mục tiêu: {goal[:75]}", force=True)
        try:
            report, files_out = await run_agent_task(uid, goal, card)
            await _reply_md(update.message, report)
            active_fp = user_files.get(uid) or ""
            for out_fp in files_out:
                if os.path.exists(out_fp):
                    with open(out_fp, "rb") as fh:
                        await context.bot.send_document(
                            chat_id=update.message.chat_id,
                            document=fh,
                            filename=os.path.basename(out_fp),
                            caption="File xuất ra từ Agent.",
                        )
                    await _cleanup_after_ipa_job(
                        active_fp, out_fp, keep_output=False, protected=[active_fp] if active_fp else []
                    )
            await asyncio.to_thread(memory_store.save_message, uid, "user", f"[Agent]: {goal}")
            await asyncio.to_thread(memory_store.save_message, uid, "assistant", report[:2000])
        except Exception as e:
            await card.update(state="Lỗi", error=str(e), force=True)


async def cmd_ipa(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    uid = update.effective_user.id
    fp = user_files.get(uid)
    if not fp or not os.path.exists(fp):
        await update.message.reply_text("Chưa có tệp nào đang chọn. Gửi file `.ipa`/`.zip` hoặc dùng `/loadfile`.")
        return

    args = context.args or []
    sub = args[0].lower() if args else "help"

    if sub == "unpack":
        ok, info = await asyncio.to_thread(unpack_ipa_workspace, fp)
        await _reply_md(update.message, info if ok else f"Lỗi: {info}")
    elif sub == "ls":
        ext = args[1] if len(args) > 1 else ""
        out = await asyncio.to_thread(list_workspace_files, fp, ext)
        await _reply_md(update.message, out)
    elif sub == "grep":
        if len(args) < 2:
            await update.message.reply_text("Cú pháp: `/ipa grep <từ_khóa>`", parse_mode="Markdown")
            return
        kw = " ".join(args[1:])
        out = await asyncio.to_thread(search_in_workspace, fp, kw)
        await _reply_md(update.message, out)
    elif sub == "patch_hex":
        if len(args) < 4:
            await update.message.reply_text(
                "Cú pháp: `/ipa patch_hex <đường_dẫn_trong_work> <hex_cũ> <hex_mới>`",
                parse_mode="Markdown",
            )
            return
        out = await asyncio.to_thread(patch_workspace_hex_or_file, fp, args[1], args[2], args[3])
        await _reply_md(update.message, out)
    elif sub == "scan":
        kws = [p.strip() for p in args[1].split(",") if p.strip()] if len(args) > 1 else None
        wait_msg = await update.message.reply_text("⏳ Đang quét Mach-O tìm hàm check license...")
        card = LiveStatusCard(wait_msg, "Quét Mach-O", total_steps=2)
        await card.update(step=1, state="find_checks", log_line=os.path.basename(fp), force=True)
        out = await asyncio.to_thread(_exec_agent_tool_sync, uid, "scan_macho", {"keywords": kws}, [])
        await card.update(step=2, state="Hoàn tất", log_line="đã quét", done=True, force=True)
        await _reply_md(update.message, out)
    elif sub == "apk":
        await cmd_apk(update, context)
    elif sub == "clean":
        cleaned = await asyncio.to_thread(cleanup_ipa_artifacts, fp, False)
        await _reply_md(update.message, f"Đã dọn thư mục tạm/workspace: `{', '.join(cleaned) or 'không có'}`.")
    elif sub == "pack":
        wait_msg = await update.message.reply_text("⏳ Đang đóng gói lại file `.ipa`...")
        card = LiveStatusCard(wait_msg, "Đóng gói IPA", total_steps=2)
        await card.update(step=1, state="Đang nén workspace", log_line=os.path.basename(fp), force=True)
        ok, info, out_path = await asyncio.to_thread(pack_workspace_to_ipa, fp, OUTPUT_DIR, MAX_UPLOAD_DIR_BYTES)
        await card.update(
            step=2,
            state="Hoàn tất" if ok else "Lỗi",
            log_line=info[:80],
            done=ok,
            error=None if ok else info,
            force=True,
        )
        if ok and out_path and os.path.exists(out_path):
            with open(out_path, "rb") as fh:
                await context.bot.send_document(
                    chat_id=update.message.chat_id,
                    document=fh,
                    filename=os.path.basename(out_path),
                    caption="IPA đã đóng gói lại từ workspace.",
                )
            await _cleanup_after_ipa_job(fp, out_path, keep_output=False, protected=[fp])
    else:
        await update.message.reply_text(
            "**Lệnh mổ/sửa/đóng gói IPA (và APK):**\n"
            "- `/ipa unpack` — giải nén file hiện tại vào workspace\n"
            "- `/ipa ls [.dylib|.plist]` — liệt kê file trong workspace\n"
            "- `/ipa grep <từ_khóa>` — tìm chuỗi trong workspace\n"
            "- `/ipa patch_hex <file_rel> <old_hex> <new_hex>` — ghi đè hex\n"
            "- `/ipa scan [kw1,kw2]` — quét Mach-O tìm hàm check license thật → in candidate + Frida script\n"
            "- `/ipa pack` — đóng gói lại thành `.ipa`, xuất file và dọn tạm\n"
            "- `/ipa clean` — xóa ngay thư mục giải nén/workspace tạm\n"
            "- `/apk [scan] [kw1,kw2]` — crack license APK Android (decode smali → patch → ký lại)",
            parse_mode="Markdown",
        )


async def cmd_apk(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    uid = update.effective_user.id
    fp = user_files.get(uid)
    if not fp or not os.path.exists(fp):
        await update.message.reply_text("Chưa có tệp nào đang chọn. Gửi file `.apk` trước đã.")
        return
    if not fp.lower().endswith(".apk"):
        await update.message.reply_text("Tệp đang chọn không phải `.apk`. Dùng `/files <stt>` để chọn đúng file.")
        return

    args = context.args or []
    scan_only = False
    kws = None
    for a in args:
        al = a.lower()
        if al in ("scan", "--scan", "-s"):
            scan_only = True
        elif al in ("crack", "--crack", "-c"):
            scan_only = False
        else:
            kws = [p.strip() for p in a.split(",") if p.strip()]

    wait_msg = await update.message.reply_text(
        "⏳ Đang mổ APK: decode smali → định vị hàm VIP/license..."
    )
    card = LiveStatusCard(wait_msg, "Crack APK", total_steps=4)
    await card.update(step=1, state="apktool decode", log_line=os.path.basename(fp), force=True)
    ok, msg, out_apk = await asyncio.to_thread(
        crack_apk_smali, fp, OUTPUT_DIR, kws, 1, scan_only
    )
    await card.update(
        step=4,
        state="Hoàn tất" if ok else "Lỗi",
        log_line=(msg or "")[:90].replace("\n", " "),
        done=ok,
        error=None if ok else (msg or "")[:200],
        force=True,
    )
    await _reply_md(update.message, msg or "(không có log)")
    if ok and out_apk and os.path.exists(out_apk):
        with open(out_apk, "rb") as fh:
            await context.bot.send_document(
                chat_id=update.message.chat_id,
                document=fh,
                filename=os.path.basename(out_apk),
                caption="APK đã crack + ký lại (v1/v2/v3).",
            )


async def cmd_files(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user:
        return
    if not await _ensure_admin(update, reply_deny=True):
        return
    uid = update.effective_user.id
    items = [p for p in user_files_list.get(uid, []) if os.path.exists(p)]
    user_files_list[uid] = items
    if not items:
        await update.message.reply_text("Hiện chưa có tệp nào trong phiên. Gửi tệp đính kèm để thêm.")
        return

    if context.args and context.args[0].isdigit():
        idx = int(context.args[0]) - 1
        if 0 <= idx < len(items):
            user_files[uid] = items[idx]
            await update.message.reply_text(
                f"Đã chuyển tệp làm việc sang `#{idx + 1}`: `{os.path.basename(items[idx])}`",
                parse_mode="Markdown",
            )
            return

    active = user_files.get(uid)
    lines = ["**Danh sách tệp trong phiên (gõ `/files <stt>` để chọn tệp chính):**\n"]
    for i, fp in enumerate(items, start=1):
        mark = " *(đang chọn)*" if fp == active else ""
        sz_mb = os.path.getsize(fp) / (1024 * 1024)
        lines.append(f"{i}. `{os.path.basename(fp)}` (`{sz_mb:.1f} MB`){mark}")
    await _reply_md(update.message, "\n".join(lines))


async def cmd_skills(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not await _ensure_admin(update, reply_deny=True):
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
    if not _is_admin(update.effective_user):
        await query.answer("Chỉ admin mới dùng được bot.", show_alert=True)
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


async def cmd_remember(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    if not context.args:
        await update.message.reply_text("Cú pháp: `/remember <nội dung cần nhớ>`", parse_mode="Markdown")
        return
    uid = update.effective_user.id
    content = " ".join(context.args).strip()
    ok, mem_id = await asyncio.to_thread(memory_store.add_memory, uid, content, "manual")
    if ok:
        await update.message.reply_text(f"Đã lưu trí nhớ `#{mem_id}`: {content}", parse_mode="Markdown")
    else:
        await update.message.reply_text("Không lưu được trí nhớ rỗng.")


async def cmd_memories(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    uid = update.effective_user.id
    items = await asyncio.to_thread(memory_store.list_memories, uid, 25)
    if not items:
        await update.message.reply_text("Chưa có trí nhớ nào được lưu. Dùng `/remember <nội dung>` để thêm.", parse_mode="Markdown")
        return
    lines = ["**Trí nhớ riêng đang lưu:**\n"]
    for it in items:
        lines.append(f"- `#{it['id']}` [{it['category']}]: {it['content']}")
    await _reply_md(update.message, "\n".join(lines))


async def cmd_forget(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    if not context.args:
        await update.message.reply_text("Cú pháp: `/forget <id hoặc từ khóa | all>`", parse_mode="Markdown")
        return
    uid = update.effective_user.id
    target = " ".join(context.args).strip()
    if target.lower() == "all":
        count = await asyncio.to_thread(memory_store.clear_memories, uid)
        await update.message.reply_text(f"Đã xóa `{count}` trí nhớ.", parse_mode="Markdown")
        return
    count = await asyncio.to_thread(memory_store.forget_memory, uid, target)
    await update.message.reply_text(f"Đã xóa `{count}` mục khớp `{target}`.", parse_mode="Markdown")


async def cmd_coding_ctx(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    uid = update.effective_user.id
    grouped = await asyncio.to_thread(coding_learner.get_top_knowledge, uid, 6)
    if not grouped:
        await update.message.reply_text(
            "Bot chưa ghi nhận dữ liệu code nào. Hãy dán đoạn code, file hoặc lỗi anh đang làm để bot tự học."
        )
        return
    lines = ["**Những gì bot đã tự học từ code của anh:**\n"]
    for kind, items in grouped.items():
        lines.append(f"**{kind}:**")
        for it in items:
            lines.append(f"- `{it['topic']}` (x{it['hits']}): {it['detail']}")
    await _reply_md(update.message, "\n".join(lines))


async def cmd_theos(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    uid = update.effective_user.id
    if not context.args:
        await update.message.reply_text(
            "Dùng `/theos init <TênTweak> [bundle_id]`, `/theos save <file> :: <code_1_dòng>`, "
            "`/theos ls`, `/theos cat <TênTweak>/Tweak.x`, `/theos make`, hoặc `/theos python3 -c \"...\"`.",
            parse_mode="Markdown",
        )
        return
    cmd_str = " ".join(context.args).strip()
    wait_msg = await update.message.reply_text("Đang chạy trong môi trường giả lập Theos...")
    out = await asyncio.to_thread(theos_sim.run_command, uid, cmd_str)
    await asyncio.to_thread(coding_learner.learn_from_turn, uid, f"[theos]: {cmd_str}\n{out[:400]}", out[:400])
    await _edit_md(wait_msg, f"**[THEOS SIM]**\n```\n{out}\n```")


async def cmd_clear_dead(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not await _ensure_admin(update, reply_deny=True):
        return
    n = len(_cooldown_until)
    _cooldown_until.clear()
    await update.message.reply_text(f"Đã xóa `{n}` model khỏi danh sách cooldown.", parse_mode="Markdown")


async def reset(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.effective_user or not await _ensure_admin(update, reply_deny=True):
        return
    uid = update.effective_user.id
    await asyncio.to_thread(memory_store.clear_history, uid)
    user_skills.pop(uid, None)
    _cooldown_until.clear()
    await update.message.reply_text("Đã xóa lịch sử hội thoại và reset cooldown model.")


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not msg.document or not update.effective_user:
        return
    if not await _ensure_admin(update, reply_deny=False):
        return
    doc = msg.document
    name = os.path.basename(doc.file_name or "file")
    user_id = update.effective_user.id
    if not name.lower().endswith(SUPPORTED_DOC_EXTS):
        await msg.reply_text(
            "Định dạng chưa hỗ trợ. Hỗ trợ: `.ipa`, `.apk`, `.zip`, `.dylib`, `.deb`, `.3105`, `.plist`, `.json`, `.txt`, `.py`, `.x`, `.xm`, `.m`, `.h`, `.c`, `.cpp`, `.sh`.",
            parse_mode="Markdown",
        )
        return

    limit_mb = MAX_TG_DOWNLOAD // (1024 * 1024)
    sz_mb = (doc.file_size or 0) / (1024 * 1024)
    if doc.file_size and doc.file_size > MAX_TG_DOWNLOAD:
        if ACTIVE_TG_API_SERVER:
            warn_text = f"⚠️ File {sz_mb:.1f} MB vượt quá giới hạn {limit_mb} MB của Local Bot API."
        elif TG_API_SERVER:
            warn_text = (
                f"⚠️ File {sz_mb:.1f} MB vượt giới hạn 50 MB do `TG_API_SERVER` (`{TG_API_SERVER}`) chưa kết nối được."
            )
        else:
            warn_text = f"⚠️ File {sz_mb:.1f} MB cần Local Bot API server (`--local`) mới nhận được trực tiếp qua Telegram!"
        await msg.reply_text(warn_text, parse_mode="Markdown")
        return

    bar_init = "[████░░░░░░░░░░░░░░░░]"
    msg_wait = await msg.reply_text(
        f"⏳ Đang nhận `{name}`...\n`{bar_init}` `{sz_mb:.1f} MB`",
        parse_mode="Markdown",
    )
    try:
        f = await context.bot.get_file(doc.file_id)
        if f.file_size and f.file_size > MAX_TG_DOWNLOAD:
            await msg_wait.edit_text(
                f"⚠️ File {sz_mb:.1f} MB cần Local Bot API server (`--local`) mới nhận được trực tiếp qua Telegram!",
                parse_mode="Markdown",
            )
            return

        bar_mid = "[████████████░░░░░░░░]"
        await msg_wait.edit_text(
            f"⏳ Đang nhận `{name}`...\n`{bar_mid}` `{sz_mb:.1f} MB`",
            parse_mode="Markdown",
        )

        filepath = os.path.join(UPLOAD_DIR, f"{user_id}_{int(time.time())}_{name}")
        await f.download_to_drive(custom_path=filepath)

        await asyncio.to_thread(enforce_disk_budget, UPLOAD_DIR, MAX_UPLOAD_DIR_BYTES, [filepath])
        kept = _register_user_file(user_id, filepath)
        await asyncio.to_thread(memory_store.save_message, user_id, "user", f"[File uploaded]: {name}")

        real_mb = os.path.getsize(filepath) / (1024 * 1024)
        bar_done = "[████████████████████]"
        keyboard = [
            [InlineKeyboardButton("🤖 Chạy Agent mổ & xử lý file", callback_data="action_agent")],
            [InlineKeyboardButton("🔍 Soi cấu trúc tệp", callback_data="action_inspect")],
            [InlineKeyboardButton("🛠 Auto Patch & Xuất IPA", callback_data="action_patch")],
            [InlineKeyboardButton("🔑 Quét tìm Key/URL", callback_data="action_scan")],
            [InlineKeyboardButton("❌ Hủy tệp hiện tại", callback_data="action_cancel")],
        ]
        await msg_wait.edit_text(
            f"⏳ Đã nhận `{name}` (`{real_mb:.1f} MB`, giữ `{len(kept)}` tệp)\n"
            f"`{bar_done}` `{real_mb:.1f} MB`\n\n"
            f"⚡ Nhận tệp thành công! Chọn thao tác:",
            reply_markup=InlineKeyboardMarkup(keyboard),
            parse_mode="Markdown",
        )
    except Exception as e:
        await msg_wait.edit_text(f"❌ Lỗi tải tệp `{name}`: `{e}`", parse_mode="Markdown")


async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if not query or not update.effective_user or not query.message:
        return
    if not _is_admin(update.effective_user):
        await query.answer("Bot chỉ hoạt động với admin.", show_alert=True)
        return
    await query.answer()
    user_id = update.effective_user.id
    action = query.data

    if action == "live_stop":
        card = active_live_cards.get(user_id)
        if card:
            card.request_stop()
            await card.update(state="Đang dừng", log_line="Admin bấm nút Dừng", force=True)
        else:
            await query.edit_message_text("🛑 Tác vụ đã kết thúc hoặc không còn chạy.")
        return

    filepath = user_files.get(user_id)

    if action == "action_cancel":
        if filepath:
            await asyncio.to_thread(cleanup_ipa_artifacts, filepath, False)
            await asyncio.to_thread(remove_path_safe, filepath)
        if user_id in user_files_list and filepath:
            user_files_list[user_id] = [p for p in user_files_list[user_id] if p != filepath]
        remain = [p for p in user_files_list.get(user_id, []) if os.path.exists(p)]
        if remain:
            user_files[user_id] = remain[-1]
            await query.edit_message_text(
                f"Đã bỏ tệp cũ, đang chọn `{os.path.basename(remain[-1])}`.",
                parse_mode="Markdown",
            )
        else:
            user_files.pop(user_id, None)
            await query.edit_message_text("Đã hủy.")
        return

    if not filepath or not os.path.exists(filepath):
        await query.edit_message_text("Không tìm thấy file trên server.")
        return

    app_key = os.path.basename(filepath)

    if action == "action_agent":
        async with _lock(user_id):
            card = LiveStatusCard(query.message, f"Agent: {app_key}", total_steps=MAX_AGENT_STEPS)
            await card.update(step=0, state="Đang khởi chạy", log_line="Bắt đầu mổ & phân tích file", force=True)
            try:
                goal = (
                    "Hãy giải nén tệp đang chọn vào workspace, liệt kê các file quan trọng, "
                    "tìm các chuỗi/hàm liên quan đến license/key/auth và báo cáo chi tiết cấu trúc cho anh Nghĩa."
                )
                report, files_out = await run_agent_task(user_id, goal, card)
                await _reply_md(query.message, report)
                for out_fp in files_out:
                    if os.path.exists(out_fp):
                        with open(out_fp, "rb") as fh:
                            await context.bot.send_document(
                                chat_id=query.message.chat_id,
                                document=fh,
                                filename=os.path.basename(out_fp),
                                caption="File xuất ra từ Agent.",
                            )
                        await _cleanup_after_ipa_job(filepath, out_fp, keep_output=False, protected=[filepath])
            except Exception as e:
                await card.update(state="Lỗi Agent", error=str(e), force=True)

    elif action == "action_inspect":
        card = LiveStatusCard(query.message, f"Soi cấu trúc: {app_key}", total_steps=2)
        await card.update(step=1, state="Đang soi cấu trúc", log_line=app_key, force=True)
        try:
            report = await asyncio.to_thread(inspect_any_file_or_archive, filepath)
            await card.update(step=2, state="Hoàn tất", log_line="Đã đọc xong cấu trúc", done=True, force=True)
            first_line = report.splitlines()[1] if len(report.splitlines()) > 1 else report[:200]
            await asyncio.to_thread(memory_store.add_app_note, user_id, app_key, f"Đã soi: {first_line}")
            await asyncio.to_thread(memory_store.save_message, user_id, "user", f"[Inspect file]: {app_key}")
            await asyncio.to_thread(memory_store.save_message, user_id, "assistant", report[:2000])
            await _reply_md(query.message, report)
        except Exception as e:
            await card.update(state="Lỗi soi cấu trúc", error=str(e), force=True)
        finally:
            await asyncio.to_thread(cleanup_ipa_artifacts, filepath, False)

    elif action == "action_patch":
        if not filepath.lower().endswith(".ipa"):
            await query.message.reply_text("Auto Patch IPA chỉ áp dụng cho file `.ipa`.")
            return
        card = LiveStatusCard(query.message, f"Auto Patch IPA: {app_key}", total_steps=3)
        await card.update(step=1, state="Đang giải nén & patch", log_line=app_key, force=True)
        try:
            msg_log, out_path = await asyncio.to_thread(
                auto_patch_and_repack,
                filepath,
                OUTPUT_DIR,
                MAX_UPLOAD_DIR_BYTES,
                MAX_UPLOAD_DIR_MB,
            )
            await card.update(
                step=2,
                state="Đang xuất IPA",
                log_line=msg_log.splitlines()[0][:80] if msg_log else "Done",
                force=True,
            )
            summary_note = msg_log.splitlines()[0] if msg_log else "Đã chạy patch IPA"
            await asyncio.to_thread(memory_store.add_app_note, user_id, app_key, f"Patch: {summary_note}")
            if not out_path:
                await card.update(step=3, state="Hoàn tất", log_line="Không có file output", done=True, force=True)
                await _reply_md(query.message, msg_log)
                return
            await card.update(step=3, state="Đang gửi IPA", log_line=os.path.basename(out_path), done=True, force=True)
            with open(out_path, "rb") as f:
                await context.bot.send_document(
                    chat_id=query.message.chat_id,
                    document=f,
                    filename=os.path.basename(out_path),
                    caption="IPA đã chỉnh sửa và đóng gói lại.",
                )
            await _cleanup_after_ipa_job(filepath, out_path, keep_output=False, protected=[filepath])
        except Exception as e:
            await card.update(state="Lỗi patch", error=str(e), force=True)

    elif action == "action_scan":
        if not filepath.lower().endswith(".ipa"):
            await query.message.reply_text("Quét sâu IPA chỉ áp dụng cho file `.ipa`.")
            return
        card = LiveStatusCard(query.message, f"Quét sâu IPA: {app_key}", total_steps=2)
        await card.update(step=1, state="Đang quét chuỗi & URL", log_line=app_key, force=True)
        try:
            extract_dir, err_or_app = await asyncio.to_thread(extract_ipa, filepath)
            if not extract_dir:
                await card.update(state="Lỗi giải nén", error=err_or_app, force=True)
                return
            scan_result = await asyncio.to_thread(deep_scan_for_keys, extract_dir)
            await card.update(step=2, state="Hoàn tất", log_line="Đã quét xong", done=True, force=True)
            await asyncio.to_thread(memory_store.add_app_note, user_id, app_key, "Đã quét chuỗi key/URL/dylib")
            await _reply_md(query.message, scan_result)
        except Exception as e:
            await card.update(state="Lỗi quét", error=str(e), force=True)


async def handle_media(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not update.effective_user:
        return
    if not await _ensure_admin(update, reply_deny=False):
        return
    user = update.effective_user
    user_id = user.id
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
                await msg.reply_text("Không trích được frame từ video.")
                return

    if not need_vision or not image_urls:
        await msg.reply_text("Không tải được dữ liệu ảnh/video (có thể file vượt giới hạn hiện tại).")
        return

    async with _lock(user_id):
        placeholder = await msg.reply_text("⏳ Đang phân tích...")
        ipa_ctx = ""
        try:
            prompt_text = raw_caption or "Phân tích gọn nội dung ảnh/video này."
            enriched_text = await _enrich_with_links(prompt_text)
            active_ipa = user_files.get(user_id)
            if active_ipa and os.path.exists(active_ipa) and active_ipa.lower().endswith(".ipa"):
                ipa_ctx = await asyncio.to_thread(inspect_ipa_structure, active_ipa)
                enriched_text = f"{enriched_text}\n\n[Ngữ cảnh tệp IPA đang chọn]:\n{ipa_ctx}"

            parts: List[Dict[str, Any]] = [{"type": "text", "text": enriched_text}]
            for url_img in image_urls:
                parts.append({"type": "image_url", "image_url": {"url": url_img}})

            final_prompt = BASE_SYSTEM_PROMPT + SKILL_PROMPTS.get(user_skills.get(user_id, ""), "")
            messages = await _build_user_messages(user_id, final_prompt, parts, raw_text=raw_caption, user=user)
            _, _, reply = await call_with_fallback(messages, True, placeholder)
            await asyncio.to_thread(memory_store.save_message, user_id, "user", note)
            await asyncio.to_thread(memory_store.save_message, user_id, "assistant", reply)
            await asyncio.to_thread(coding_learner.learn_from_turn, user_id, raw_caption, reply)
            chunks = _split(_clean_tg_markdown(reply))
            await _edit_md(placeholder, chunks[0])
            for c in chunks[1:]:
                await _reply_md(msg, c)
        except Exception as e:
            log.warning("Media AI fallback failed, switching to local brain: %s", e)
            offline_reply = await _fallback_brain_answer(user_id, note, ipa_ctx)
            await asyncio.to_thread(memory_store.save_message, user_id, "user", note)
            await asyncio.to_thread(memory_store.save_message, user_id, "assistant", offline_reply[:2000])
            await asyncio.to_thread(coding_learner.learn_from_turn, user_id, raw_caption, offline_reply)
            chunks = _split(_clean_tg_markdown(offline_reply))
            await _edit_md(placeholder, chunks[0])
            for c in chunks[1:]:
                await _reply_md(msg, c)


async def chat_ai(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    msg = update.message
    if not msg or not msg.text or not update.effective_user:
        return
    if not await _ensure_admin(update, reply_deny=False):
        return
    user = update.effective_user
    user_id = user.id
    prompt_text = msg.text.strip()

    async with _lock(user_id):
        placeholder = await msg.reply_text("⏳ Đang xử lý...")
        ipa_ctx = ""
        try:
            saved_ws_files = await asyncio.to_thread(theos_sim.auto_save_code_from_message, user_id, prompt_text)
            if saved_ws_files:
                await asyncio.to_thread(
                    memory_store.add_memory,
                    user_id,
                    f"Đã lưu code vào workspace Theos: {', '.join(saved_ws_files)}",
                    "theos",
                )

            has_url = bool(URL_PATTERN.search(prompt_text))
            if has_url:
                await _edit_md(placeholder, "⏳ Đang đọc link...")
            enriched = await _enrich_with_links(prompt_text)

            active_file = user_files.get(user_id)
            if active_file and os.path.exists(active_file) and active_file.lower().endswith(".ipa"):
                ipa_ctx = await asyncio.to_thread(inspect_ipa_structure, active_file)
                enriched = f"{enriched}\n\n[Ngữ cảnh tệp IPA đang chọn]:\n{ipa_ctx}"

            final_prompt = BASE_SYSTEM_PROMPT + SKILL_PROMPTS.get(user_skills.get(user_id, ""), "")
            messages = await _build_user_messages(user_id, final_prompt, enriched, raw_text=prompt_text, user=user)

            _, _, reply = await call_with_fallback(messages, False, placeholder)
            await asyncio.to_thread(memory_store.save_message, user_id, "user", prompt_text)
            await asyncio.to_thread(memory_store.save_message, user_id, "assistant", reply)
            await asyncio.to_thread(coding_learner.learn_from_turn, user_id, prompt_text, reply)

            chunks = _split(_clean_tg_markdown(reply))
            await _edit_md(placeholder, chunks[0])
            for c in chunks[1:]:
                await _reply_md(msg, c)
        except Exception as e:
            log.warning("AI fallback failed, switching to local brain: %s", e)
            offline_reply = await _fallback_brain_answer(user_id, prompt_text, ipa_ctx)
            await asyncio.to_thread(memory_store.save_message, user_id, "user", prompt_text)
            await asyncio.to_thread(memory_store.save_message, user_id, "assistant", offline_reply[:2000])
            await asyncio.to_thread(coding_learner.learn_from_turn, user_id, prompt_text, offline_reply)
            chunks = _split(_clean_tg_markdown(offline_reply))
            await _edit_md(placeholder, chunks[0])
            for c in chunks[1:]:
                await _reply_md(msg, c)


async def unknown_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not update.message.text:
        return
    if not await _ensure_admin(update, reply_deny=False):
        return
    cmd = update.message.text.split()[0]
    await update.message.reply_text(
        f"Lệnh `{cmd}` không tồn tại.\n"
        "Lệnh hỗ trợ: `/agent`, `/macos`, `/ipa`, `/apk`, `/files`, `/loadfile`, `/skills`, `/remember`, `/memories`, `/forget`, `/coding_ctx`, `/theos`, `/geo`, `/cf`, `/clear_dead`, `/run`, `/reset`.",
        parse_mode="Markdown",
    )


async def cmd_geo(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not update.message or not await _ensure_admin(update, reply_deny=True):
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
    if not update.message or not await _ensure_admin(update, reply_deny=True):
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
    user = update.effective_user
    user_id = user.id
    if not _is_admin(user):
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
        chunks = _split(_clean_tg_markdown(out), size=3500)
        await _edit_md(msg, f"**[OUTPUT]**\n```bash\n{chunks[0]}\n```")
        for c in chunks[1:]:
            await _reply_md(update.message, f"```bash\n{c}\n```")
        await asyncio.to_thread(memory_store.save_message, user_id, "user", f"[Run]: {cmd}")
        await asyncio.to_thread(memory_store.save_message, user_id, "assistant", f"[Output]: {out[:500]}")
    except Exception as e:
        await msg.edit_text(f"Lỗi chạy lệnh: {e}")


def main() -> None:
    global ACTIVE_TG_API_SERVER, MAX_TG_DOWNLOAD
    if not BOT_TOKEN:
        raise SystemExit("Thiếu BOT_TOKEN")
    cleanup_upload_dir(UPLOAD_DIR, MAX_UPLOAD_DIR_BYTES)
    cleanup_upload_dir(OUTPUT_DIR, MAX_UPLOAD_DIR_BYTES)

    builder = (
        Application.builder()
        .token(BOT_TOKEN)
        .connect_timeout(15)
        .read_timeout(60)
        .write_timeout(60)
        .pool_timeout(15)
    )
    if TG_API_SERVER and _check_tg_api_server(TG_API_SERVER):
        ACTIVE_TG_API_SERVER = TG_API_SERVER.rstrip("/")
        MAX_TG_DOWNLOAD = 2000 * 1024 * 1024
        builder = builder.base_url(f"{ACTIVE_TG_API_SERVER}/bot").base_file_url(f"{ACTIVE_TG_API_SERVER}/file/bot")
        log.info("Đã kết nối Local Bot API: %s (limit 2000 MB)", ACTIVE_TG_API_SERVER)
    else:
        ACTIVE_TG_API_SERVER = ""
        MAX_TG_DOWNLOAD = 50 * 1024 * 1024
        if TG_API_SERVER:
            log.warning("TG_API_SERVER=%s chưa kết nối được -> tạm dùng API mặc định (50 MB).", TG_API_SERVER)

    app = builder.build()

    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("loadfile", cmd_loadfile))
    app.add_handler(CommandHandler("macos", cmd_macos))
    app.add_handler(CommandHandler("agent", cmd_agent))
    app.add_handler(CommandHandler("ipa", cmd_ipa))
    app.add_handler(CommandHandler("apk", cmd_apk))
    app.add_handler(CommandHandler("files", cmd_files))
    app.add_handler(CommandHandler("skills", cmd_skills))
    app.add_handler(CommandHandler("remember", cmd_remember))
    app.add_handler(CommandHandler("memories", cmd_memories))
    app.add_handler(CommandHandler("forget", cmd_forget))
    app.add_handler(CommandHandler("coding_ctx", cmd_coding_ctx))
    app.add_handler(CommandHandler("theos", cmd_theos))
    app.add_handler(CommandHandler("geo", cmd_geo))
    app.add_handler(CommandHandler("cf", cmd_cf))
    app.add_handler(CommandHandler("clear_dead", cmd_clear_dead))
    app.add_handler(CommandHandler("reset", reset))
    app.add_handler(CommandHandler("run", cmd_run))
    app.add_handler(CallbackQueryHandler(skill_button, pattern="^skill_"))
    app.add_handler(CallbackQueryHandler(button_handler, pattern="^(action_|live_stop)"))
    app.add_handler(MessageHandler(filters.Document.ALL, handle_document))
    app.add_handler(MessageHandler(filters.PHOTO | filters.VIDEO | filters.VIDEO_NOTE | filters.ANIMATION, handle_media))
    app.add_handler(MessageHandler(filters.COMMAND, unknown_command))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))

    log.info("Bot đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()