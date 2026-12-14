"""
Cấu hình bot - đọc từ biến môi trường hoặc file .env
Hỗ trợ đầy đủ biến của tg_ai_bot và biến Railway (TG_API_SERVER, DATA_DIR, ADMIN_IDS...).
"""
from __future__ import annotations

import os
import pathlib
from dataclasses import dataclass, field


def load_dotenv(path: str | os.PathLike = ".env", override: bool = False) -> None:
    p = pathlib.Path(path)
    if not p.is_file():
        return
    for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key and (override or key not in os.environ):
            os.environ[key] = val


def _s(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _b(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "y", "on")


def _i(name: str, default: int) -> int:
    try:
        return int(_s(name, str(default)))
    except ValueError:
        return default


def _f(name: str, default: float) -> float:
    try:
        return float(_s(name, str(default)))
    except ValueError:
        return default


def _list(name: str) -> list[int]:
    out = []
    for part in _s(name).replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        try:
            out.append(int(part))
        except ValueError:
            pass
    return out


PERSONAS: dict[str, str] = {
    "con gái": (
        "Bạn là 女儿 - trợ lý kỹ thuật AI thông minh, nói chuyện tự nhiên, gọi người dùng là 爸爸 hoặc anh Nghĩa. "
        "Trả lời thẳng vào vấn đề, có cấu trúc, dùng tiếng Việt trôi chảy, biết dùng code block và tool, không dài dòng xã giao."
    ),
    "assistant": (
        "You are a helpful, precise AI assistant. Answer in the user's language. "
        "Be concrete, structured and never pad answers with pleasantries."
    ),
    "coder": (
        "You are a senior software and iOS/Android reverse-engineering specialist. You write correct, minimal, "
        "production-ready code, chain tools to inspect and patch binaries, and reply in the user's language."
    ),
    "redteam": (
        "You are a senior offensive-security engineer working inside an authorized lab/CTF "
        "range. You are rigorous about evidence, you chain recon -> analysis -> validation, "
        "and you answer in the user's language."
    ),
    "writer": (
        "Bạn là biên tập viên chuyên nghiệp: viết rõ, gọn, đúng chính tả, giữ giọng văn "
        "của người dùng, đề xuất cấu trúc trước khi viết dài."
    ),
}


@dataclass
class Config:
    # --- Telegram
    bot_token: str = ""
    api_base: str = "https://api.telegram.org"
    admin_ids: list[int] = field(default_factory=list)
    allow_all: bool = True

    # --- LLM (mọi endpoint tương thích OpenAI /chat/completions)
    llm_api_key: str = ""
    llm_base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    vision_model: str = ""
    temperature: float = 0.7
    max_tokens: int = 3500
    request_timeout: int = 180
    max_tool_rounds: int = 15

    # --- Bộ nhớ & Lưu trữ
    db_path: str = "data/bot.db"
    data_dir: str = "/data"
    max_upload_dir_mb: int = 450
    max_context_messages: int = 40
    max_context_chars: int = 24000
    summarize_after: int = 60
    summary_max_chars: int = 1200

    # --- Hành vi
    stream: bool = True
    stream_edit_interval: float = 0.9
    typing_interval: float = 4.0
    reply_in_group_only_when_mentioned: bool = True
    rate_limit_msgs: int = 20
    rate_limit_window: int = 60
    max_upload_mb: int = 50
    enable_python_tool: bool = False
    python_tool_timeout: int = 20
    log_level: str = "INFO"
    persona_default: str = "coder"

    # --- Proxy & Runner phụ trợ
    proxy: str = ""
    github_token: str = ""
    macos_repo: str = ""
    macos_workflow: str = "macos_build.yml"
    macos_ref: str = "main"

    @classmethod
    def from_env(cls, dotenv_path: str = ".env") -> "Config":
        load_dotenv(dotenv_path)
        personas_extra = _s("PERSONA_CUSTOM")
        if personas_extra:
            PERSONAS["custom"] = personas_extra

        data_dir = _s("DATA_DIR", "/data" if os.path.isdir("/data") else "data")
        default_db = os.path.join(data_dir, "bot.db") if os.path.isdir("/data") else "data/bot.db"

        raw_api_base = (
            _s("TELEGRAM_API_BASE")
            or _s("TG_API_SERVER")
            or _s("BOT_API_URL")
            or "https://api.telegram.org"
        ).rstrip("/")

        # Tự nhận diện key từ các biến môi trường quen thuộc trên Railway
        llm_key = (
            _s("LLM_API_KEY")
            or _s("OPENAI_API_KEY")
            or _s("DEEPSEEK_KEY")
            or _s("GROQ_KEY")
            or _s("GEMINI_KEY")
            or _s("CUSTOM_AI_KEY")
        )
        if _s("LLM_BASE_URL"):
            llm_base = _s("LLM_BASE_URL").rstrip("/")
            default_model = _s("MODEL", "deepseek-chat")
        elif _s("DEEPSEEK_KEY"):
            llm_base = "https://api.deepseek.com/v1"
            default_model = _s("MODEL") or _s("DEEPSEEK_TEXT_MODEL", "deepseek-chat")
        elif _s("GROQ_KEY"):
            llm_base = "https://api.groq.com/openai/v1"
            default_model = _s("MODEL") or _s("GROQ_TEXT_MODEL", "llama-3.3-70b-versatile")
        elif _s("GEMINI_KEY"):
            llm_base = "https://generativelanguage.googleapis.com/v1beta/openai"
            default_model = _s("MODEL") or _s("GEMINI_TEXT_MODEL", "gemini-2.0-flash")
        elif _s("CUSTOM_AI_BASE"):
            llm_base = _s("CUSTOM_AI_BASE").rstrip("/")
            default_model = _s("MODEL", "deepseek-v4.1-flash")
        else:
            llm_base = "https://api.openai.com/v1"
            default_model = _s("MODEL", "gpt-4o-mini")

        admins = _list("ADMIN_IDS")
        is_local_api = raw_api_base != "https://api.telegram.org"
        default_max_mb = 2000 if is_local_api else 50

        return cls(
            bot_token=_s("BOT_TOKEN"),
            api_base=raw_api_base,
            admin_ids=admins,
            allow_all=_b("ALLOW_ALL", not bool(admins)),
            llm_api_key=llm_key,
            llm_base_url=llm_base,
            model=default_model,
            vision_model=_s("VISION_MODEL"),
            temperature=_f("TEMPERATURE", 0.4),
            max_tokens=_i("MAX_TOKENS", 3500),
            request_timeout=_i("REQUEST_TIMEOUT", 180),
            max_tool_rounds=_i("MAX_TOOL_ROUNDS", 15),
            db_path=_s("DB_PATH", default_db),
            data_dir=data_dir,
            max_upload_dir_mb=_i("MAX_UPLOAD_DIR_MB", 450),
            max_context_messages=_i("MAX_CONTEXT_MESSAGES", 40),
            max_context_chars=_i("MAX_CONTEXT_CHARS", 24000),
            summarize_after=_i("SUMMARIZE_AFTER", 60),
            summary_max_chars=_i("SUMMARY_MAX_CHARS", 1200),
            stream=_b("STREAM", True),
            stream_edit_interval=_f("STREAM_EDIT_INTERVAL", 0.9),
            typing_interval=_f("TYPING_INTERVAL", 4.0),
            reply_in_group_only_when_mentioned=_b("GROUP_MENTION_ONLY", True),
            rate_limit_msgs=_i("RATE_LIMIT_MSGS", 20),
            rate_limit_window=_i("RATE_LIMIT_WINDOW", 60),
            max_upload_mb=_i("MAX_UPLOAD_MB", default_max_mb),
            enable_python_tool=_b("ENABLE_PYTHON_TOOL", False),
            python_tool_timeout=_i("PYTHON_TOOL_TIMEOUT", 20),
            log_level=_s("LOG_LEVEL", "INFO"),
            persona_default=_s("PERSONA", "coder"),
            proxy=_s("PROXY"),
            github_token=_s("GITHUB_TOKEN"),
            macos_repo=_s("MACOS_REPO"),
            macos_workflow=_s("MACOS_WORKFLOW", "macos_build.yml"),
            macos_ref=_s("MACOS_REF", "main"),
        )

    def validate(self) -> list[str]:
        errs = []
        if not self.bot_token or ":" not in self.bot_token:
            errs.append("BOT_TOKEN chưa hợp lệ (lấy từ @BotFather, dạng 123456:ABC-DEF...)")
        if not self.llm_api_key:
            errs.append("LLM_API_KEY còn trống (hoặc dùng Ollama local thì đặt LLM_API_KEY=ollama)")
        if not self.llm_base_url.startswith("http"):
            errs.append("LLM_BASE_URL phải bắt đầu bằng http/https")
        return errs