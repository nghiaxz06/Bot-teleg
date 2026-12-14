"""
Bộ công cụ cho LLM function calling + xử lý IPA / APK / Mach-O / Theos / macOS.
Tương thích đầy đủ với test_offline.py (calculator, current_time, fetch_url, web_search, run_python)
và mở rộng thêm các tool mổ/patch file chuyên sâu.
"""
from __future__ import annotations

import ast
import asyncio
import datetime as dt
import html
import json
import logging
import math
import operator
import os
import re
import subprocess
import sys
import urllib.parse
from html.parser import HTMLParser
from typing import Any
from zoneinfo import ZoneInfo

import aiohttp

try:
    from ipa_tools import (
        auto_patch_and_repack,
        deep_scan_for_keys,
        extract_ipa,
        get_ipa_workspace_dir,
        inspect_any_file_or_archive,
        list_workspace_files,
        pack_workspace_to_ipa,
        patch_workspace_hex_or_file,
        search_in_workspace,
        unpack_ipa_workspace,
    )
except Exception:  # noqa: BLE001
    auto_patch_and_repack = None  # type: ignore[assignment]
    deep_scan_for_keys = None  # type: ignore[assignment]
    extract_ipa = None  # type: ignore[assignment]
    get_ipa_workspace_dir = None  # type: ignore[assignment]
    inspect_any_file_or_archive = None  # type: ignore[assignment]
    list_workspace_files = None  # type: ignore[assignment]
    pack_workspace_to_ipa = None  # type: ignore[assignment]
    patch_workspace_hex_or_file = None  # type: ignore[assignment]
    search_in_workspace = None  # type: ignore[assignment]
    unpack_ipa_workspace = None  # type: ignore[assignment]

try:
    from macho_patch import find_checks, gen_frida_script
except Exception:  # noqa: BLE001
    find_checks = None  # type: ignore[assignment]
    gen_frida_script = None  # type: ignore[assignment]

try:
    from smali_patch import crack_apk as crack_apk_smali
except Exception:  # noqa: BLE001
    crack_apk_smali = None  # type: ignore[assignment]

try:
    from theos_sim import TheosTerminalSimulator
except Exception:  # noqa: BLE001
    TheosTerminalSimulator = None  # type: ignore[assignment]

log = logging.getLogger("tools")


# ================================================================= html_to_text
class _TextExtractor(HTMLParser):
    SKIP_TAGS = {"script", "style", "noscript", "svg", "head"}
    BLOCK_TAGS = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article"}

    def __init__(self) -> None:
        super().__init__()
        self._skip = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS:
            self._skip += 1
        elif t in self.BLOCK_TAGS:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self.SKIP_TAGS and self._skip > 0:
            self._skip -= 1
        elif t in self.BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip == 0 and data:
            self._parts.append(data)

    def text(self) -> str:
        raw = html.unescape("".join(self._parts))
        lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw.splitlines()]
        return "\n".join(ln for ln in lines if ln)


def html_to_text(raw_html: str) -> str:
    parser = _TextExtractor()
    parser.feed(raw_html or "")
    return parser.text()


# =========================================================== safe math eval
_SAFE_FUNCS: dict[str, Any] = {
    "sqrt": math.sqrt,
    "sin": math.sin,
    "cos": math.cos,
    "tan": math.tan,
    "asin": math.asin,
    "acos": math.acos,
    "atan": math.atan,
    "log": math.log,
    "log10": math.log10,
    "exp": math.exp,
    "abs": abs,
    "round": round,
    "floor": math.floor,
    "ceil": math.ceil,
    "pow": pow,
    "min": min,
    "max": max,
}
_SAFE_CONSTS: dict[str, float] = {"pi": math.pi, "e": math.e, "tau": math.tau}
_BIN_OPS: dict[type, Any] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_UNARY_OPS: dict[type, Any] = {ast.UAdd: operator.pos, ast.USub: operator.neg}


def _eval_ast(node: ast.AST) -> float | int:
    if isinstance(node, ast.Expression):
        return _eval_ast(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.Name) and node.id in _SAFE_CONSTS:
        return _SAFE_CONSTS[node.id]
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
        left = _eval_ast(node.left)
        right = _eval_ast(node.right)
        if isinstance(node.op, ast.Pow) and abs(right) > 10000:
            raise ValueError("Số mũ quá lớn")
        return _BIN_OPS[type(node.op)](left, right)
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY_OPS:
        return _UNARY_OPS[type(node.op)](_eval_ast(node.operand))
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _SAFE_FUNCS:
        if node.keywords:
            raise ValueError("Không hỗ trợ keyword args")
        args = [_eval_ast(a) for a in node.args]
        return _SAFE_FUNCS[node.func.id](*args)
    raise ValueError("Biểu thức không hợp lệ hoặc không được phép")


# ================================================================= tool specs
BASE_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "current_time",
            "description": "Xem ngày giờ hiện tại theo múi giờ (ví dụ '+7', 'Asia/Ho_Chi_Minh', 'UTC').",
            "parameters": {
                "type": "object",
                "properties": {"tz": {"type": "string", "description": "Múi giờ, mặc định UTC"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "calculator",
            "description": "Tính biểu thức toán học chính xác (hỗ trợ sqrt, sin, cos, log, pow, pi, e).",
            "parameters": {
                "type": "object",
                "properties": {"expression": {"type": "string", "description": "Biểu thức cần tính"}},
                "required": ["expression"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "fetch_url",
            "description": "Tải và đọc nội dung văn bản/JSON từ một URL HTTP/HTTPS.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string"},
                    "max_chars": {"type": "integer", "default": 8000},
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "web_search",
            "description": "Tìm kiếm thông tin trên web qua DuckDuckGo.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer", "default": 5},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_python",
            "description": "Chạy đoạn code Python ngắn trong môi trường cách ly và trả về stdout/stderr.",
            "parameters": {
                "type": "object",
                "properties": {
                    "code": {"type": "string"},
                    "timeout": {"type": "integer", "default": 15},
                },
                "required": ["code"],
            },
        },
    },
]

RE_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "ipa_unpack",
            "description": "Giải nén tệp .ipa hoặc .zip đang chọn vào thư mục workspace để phân tích.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ipa_list_files",
            "description": "Liệt kê các tệp trong workspace của tệp đang chọn (có thể lọc theo đuôi như .dylib, .plist).",
            "parameters": {
                "type": "object",
                "properties": {"ext": {"type": "string", "description": "Đuôi file cần lọc, ví dụ .dylib"}},
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ipa_search_text",
            "description": "Tìm chuỗi ký tự ASCII/UTF-8 trong các tệp thuộc workspace của tệp đang chọn.",
            "parameters": {
                "type": "object",
                "properties": {"keyword": {"type": "string"}},
                "required": ["keyword"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ipa_read_file",
            "description": "Đọc nội dung text hoặc hex đầu tệp của một file tương đối trong workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rel_path": {"type": "string"},
                    "mode": {"type": "string", "enum": ["text", "hex"], "default": "text"},
                },
                "required": ["rel_path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ipa_write_file",
            "description": "Ghi đè nội dung text vào một file tương đối trong workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rel_path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["rel_path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ipa_patch_hex",
            "description": "Thay thế chuỗi hex trực tiếp trên binary/dylib trong workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rel_path": {"type": "string"},
                    "old_hex": {"type": "string"},
                    "new_hex": {"type": "string"},
                },
                "required": ["rel_path", "old_hex", "new_hex"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "macho_scan",
            "description": "Quét Mach-O ARM64 trong IPA/dylib tìm hàm check key/license/VIP thật và sinh Frida script.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keywords": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Từ khóa cần tìm, ví dụ ['isvip', 'checklicense']",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ipa_auto_patch",
            "description": "Tự động giải nén, patch các hàm kiểm tra license/VIP trên Mach-O ARM64 bằng LIEF và đóng gói lại .ipa.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keywords": {"type": "array", "items": {"type": "string"}},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ipa_pack",
            "description": "Đóng gói lại workspace hiện tại thành file .ipa mới để gửi về Telegram cho người dùng.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "apk_crack",
            "description": "Decode APK Android (smali), tìm & patch hàm VIP/license, build và ký lại APK.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keywords": {"type": "array", "items": {"type": "string"}},
                    "value": {"type": "integer", "default": 1},
                    "scan_only": {"type": "boolean", "default": False},
                },
            },
        },
    },
]


class ToolRunner:
    def __init__(
        self,
        enable_python: bool = False,
        python_timeout: int = 20,
        proxy: str = "",
        data_dir: str = "/data",
        max_upload_dir_mb: int = 450,
    ) -> None:
        self.enable_python = enable_python
        self.python_timeout = max(1, int(python_timeout))
        self.proxy = proxy or None
        self.data_dir = data_dir if os.path.isdir(data_dir) or not os.path.isdir("/data") else "/data"
        self.upload_dir = os.path.join(self.data_dir, "uploads")
        self.output_dir = os.path.join(self.data_dir, "output")
        self.max_upload_dir_mb = max_upload_dir_mb
        self.max_upload_dir_bytes = max_upload_dir_mb * 1024 * 1024
        self._session: aiohttp.ClientSession | None = None

        # Ngữ cảnh tệp đang chọn & file xuất ra theo từng chat_id
        self.current_chat_id: str = ""
        self.active_files: dict[str, str] = {}
        self.produced_files: dict[str, list[str]] = {}
        self.theos_sim = TheosTerminalSimulator(self.data_dir) if TheosTerminalSimulator else None

    async def session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=25))
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    def specs(self, include_re_tools: bool = False) -> list[dict[str, Any]]:
        base = [
            s for s in BASE_TOOL_SPECS
            if self.enable_python or s["function"]["name"] != "run_python"
        ]
        if include_re_tools and ipa_tools_available():
            return base + RE_TOOL_SPECS
        return base

    def _active_fp(self) -> str:
        return self.active_files.get(self.current_chat_id, "")

    def _record_output(self, path: str) -> None:
        if path and os.path.exists(path) and self.current_chat_id:
            self.produced_files.setdefault(self.current_chat_id, []).append(path)

    async def run(self, name: str, args_raw: str) -> str:
        try:
            args = json.loads(args_raw) if isinstance(args_raw, str) and args_raw.strip() else {}
            if not isinstance(args, dict):
                args = {}
        except json.JSONDecodeError:
            args = {}

        fn = getattr(self, f"tool_{name}", None)
        if not fn:
            return f"LỖI: Không có tool `{name}`."
        try:
            res = fn(**args)
            if asyncio.iscoroutine(res):
                res = await res
            return str(res)
        except TypeError as e:
            return f"LỖI tham số cho `{name}`: {e}"
        except Exception as e:  # noqa: BLE001
            return f"LỖI khi chạy `{name}`: {type(e).__name__}: {e}"

    # ------------------------------------------------------------ base tools
    async def tool_current_time(self, tz: str = "UTC") -> str:
        tz_str = (tz or "UTC").strip()
        try:
            m = re.fullmatch(r"([+-])(\d{1,2})(?::?(\d{2}))?", tz_str)
            if m:
                sign = 1 if m.group(1) == "+" else -1
                hours = int(m.group(2))
                mins = int(m.group(3) or 0)
                if hours > 23 or mins > 59:
                    return f"LỖI: Múi giờ không hợp lệ: {tz_str}"
                zone = dt.timezone(dt.timedelta(hours=sign * hours, minutes=sign * mins))
                label = f"UTC{tz_str}"
            elif tz_str.upper() == "UTC":
                zone = dt.timezone.utc
                label = "UTC"
            else:
                zone = ZoneInfo(tz_str)
                label = tz_str
            now = dt.datetime.now(zone)
            return f"Thời gian hiện tại ({label}): {now.strftime('%Y-%m-%d %H:%M:%S %Z')}"
        except Exception:  # noqa: BLE001
            return f"Không hiểu múi giờ `{tz_str}`."

    async def tool_calculator(self, expression: str = "") -> str:
        expr = (expression or "").strip()
        if not expr:
            return "LỖI: Thiếu tham số `expression`."
        try:
            tree = ast.parse(expr, mode="eval")
            val = _eval_ast(tree)
            return f"{expr} = {val}"
        except ZeroDivisionError:
            return "LỖI: Chia cho 0."
        except Exception as e:  # noqa: BLE001
            return f"LỖI: Không tính được `{expr}` ({e})."

    async def tool_fetch_url(self, url: str = "", max_chars: int = 8000) -> str:
        raw = (url or "").strip()
        if not raw:
            return "LỖI: Thiếu URL."
        if not raw.startswith(("http://", "https://")):
            if " " in raw or "." not in raw:
                return f"LỖI: URL không hợp lệ: {raw}"
            raw = "https://" + raw
        limit = max(200, min(int(max_chars or 8000), 30000))
        try:
            s = await self.session()
            headers = {"User-Agent": "Mozilla/5.0 (compatible; TGBot/1.0)"}
            async with s.get(raw, headers=headers, proxy=self.proxy) as r:
                body = await r.text(errors="replace")
                if r.status >= 400:
                    return f"LỖI HTTP {r.status} khi tải {raw}: {body[:300]}"
                ctype = r.headers.get("Content-Type", "")
                if "html" in ctype.lower():
                    body = html_to_text(body)
                return body[:limit]
        except Exception as e:  # noqa: BLE001
            return f"LỖI kết nối tới {raw}: {type(e).__name__}: {e}"

    async def tool_web_search(self, query: str = "", limit: int = 5) -> str:
        q = (query or "").strip()
        if not q:
            return "LỖI: Thiếu từ khóa tìm kiếm."
        n = max(1, min(int(limit or 5), 10))
        try:
            s = await self.session()
            url = "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(q)
            headers = {"User-Agent": "Mozilla/5.0"}
            async with s.get(url, headers=headers, proxy=self.proxy) as r:
                page = await r.text(errors="replace")
            matches = re.findall(
                r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                page,
                flags=re.DOTALL,
            )
            if not matches:
                return f"Không tìm thấy kết quả cho `{q}`."
            out = [f"Kết quả tìm kiếm cho `{q}`:"]
            for href, title_html in matches[:n]:
                title = html_to_text(title_html)
                out.append(f"- {title}: {href}")
            return "\n".join(out)
        except Exception as e:  # noqa: BLE001
            return f"LỖI tìm kiếm: {type(e).__name__}: {e}"

    async def tool_run_python(self, code: str = "", timeout: int = 15) -> str:
        if not self.enable_python:
            return "Tool run_python đang TẮT (ENABLE_PYTHON_TOOL=false)."
        src = (code or "").strip()
        if not src:
            return "LỖI: Code rỗng."
        lim = max(1, min(int(timeout or self.python_timeout), self.python_timeout))
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-c",
            src,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=lim)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return f"LỖI: Code chạy quá {lim}s nên đã bị dừng."
        out = out_b.decode("utf-8", errors="replace").strip()
        err = err_b.decode("utf-8", errors="replace").strip()
        combined = "\n".join(x for x in (out, err) if x) or "(không có output)"
        return combined[:8000]

    # ------------------------------------------------------------ RE / IPA tools
    async def tool_ipa_unpack(self) -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp):
            return "LỖI: Chưa có tệp nào đang chọn. Gửi file .ipa/.zip hoặc dùng /loadfile."
        if not unpack_ipa_workspace:
            return "LỖI: Thiếu module ipa_tools.py trên server."
        _, info = await asyncio.to_thread(unpack_ipa_workspace, fp)
        return info

    async def tool_ipa_list_files(self, ext: str = "") -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp):
            return "LỖI: Chưa có tệp nào đang chọn."
        if not list_workspace_files:
            return "LỖI: Thiếu module ipa_tools.py."
        return await asyncio.to_thread(list_workspace_files, fp, ext or "")

    async def tool_ipa_search_text(self, keyword: str = "") -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp):
            return "LỖI: Chưa có tệp nào đang chọn."
        if not search_in_workspace:
            return "LỖI: Thiếu module ipa_tools.py."
        return await asyncio.to_thread(search_in_workspace, fp, keyword)

    async def tool_ipa_read_file(self, rel_path: str = "", mode: str = "text") -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp) or not get_ipa_workspace_dir or not unpack_ipa_workspace:
            return "LỖI: Chưa có tệp nào đang chọn hoặc thiếu ipa_tools.py."
        ws_dir = get_ipa_workspace_dir(fp)
        if not os.path.isdir(ws_dir):
            await asyncio.to_thread(unpack_ipa_workspace, fp)
        rel = (rel_path or "").lstrip("/\\")
        target = os.path.abspath(os.path.join(ws_dir, rel))
        if not target.startswith(os.path.abspath(ws_dir) + os.sep) or not os.path.isfile(target):
            return f"LỖI: Không tìm thấy `{rel}` trong workspace."
        with open(target, "rb") as fh:
            blob = fh.read(6000)
        if (mode or "text").lower() == "hex":
            return f"Hex đầu file `{rel}` ({len(blob)} bytes):\n{blob[:512].hex()}"
        return blob.decode("utf-8", errors="replace")[:4500]

    async def tool_ipa_write_file(self, rel_path: str = "", content: str = "") -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp) or not get_ipa_workspace_dir or not unpack_ipa_workspace:
            return "LỖI: Chưa có tệp nào đang chọn hoặc thiếu ipa_tools.py."
        ws_dir = get_ipa_workspace_dir(fp)
        if not os.path.isdir(ws_dir):
            await asyncio.to_thread(unpack_ipa_workspace, fp)
        rel = (rel_path or "").lstrip("/\\")
        target = os.path.abspath(os.path.join(ws_dir, rel))
        if not target.startswith(os.path.abspath(ws_dir) + os.sep):
            return "LỖI: Đường dẫn nằm ngoài workspace."
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(content)
        return f"Đã ghi {len(content)} ký tự vào `{rel}`."

    async def tool_ipa_patch_hex(self, rel_path: str = "", old_hex: str = "", new_hex: str = "") -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp) or not patch_workspace_hex_or_file:
            return "LỖI: Chưa có tệp nào đang chọn hoặc thiếu ipa_tools.py."
        return await asyncio.to_thread(patch_workspace_hex_or_file, fp, rel_path, old_hex, new_hex)

    async def tool_macho_scan(self, keywords: list[str] | None = None) -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp) or not find_checks or not gen_frida_script:
            return "LỖI: Chưa có tệp nào đang chọn hoặc thiếu macho_patch.py."

        def _scan_sync() -> str:
            ws_dir = get_ipa_workspace_dir(fp) if get_ipa_workspace_dir else ""
            if ws_dir and not os.path.isdir(ws_dir) and unpack_ipa_workspace and fp.lower().endswith((".ipa", ".zip")):
                unpack_ipa_workspace(fp)
            targets: list[str] = []

            def _is_macho(p: str) -> bool:
                try:
                    with open(p, "rb") as fh:
                        return fh.read(4) in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
                except Exception:
                    return False

            if os.path.isfile(fp) and _is_macho(fp):
                targets.append(fp)
            if ws_dir and os.path.isdir(ws_dir):
                for root, _, files in os.walk(ws_dir):
                    for fn in files:
                        if fn.lower().endswith((".dylib", ".so")) or not os.path.splitext(fn)[1]:
                            p = os.path.join(root, fn)
                            if p not in targets and _is_macho(p):
                                targets.append(p)
                    if len(targets) >= 5:
                        break
            if not targets:
                return "Không tìm thấy binary Mach-O trong tệp đang chọn."
            kw_list = [str(k) for k in keywords] if keywords else None
            out_chunks = []
            for t in targets[:4]:
                cands, lg = find_checks(t, kw_list)
                out_chunks.append(f"**{os.path.basename(t)}**\n{lg[:1200]}")
                if cands:
                    out_chunks.append("Frida:\n```js\n" + gen_frida_script(cands[:4])[:1200] + "\n```")
            return "\n".join(out_chunks)[:4000]

        return await asyncio.to_thread(_scan_sync)

    async def tool_ipa_auto_patch(self, keywords: list[str] | None = None) -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp) or not fp.lower().endswith(".ipa"):
            return "LỖI: Cần chọn tệp .ipa hợp lệ trước."
        if not auto_patch_and_repack:
            return "LỖI: Thiếu module ipa_tools.py."
        os.makedirs(self.output_dir, exist_ok=True)
        kw_list = [str(k) for k in keywords] if keywords else None
        msg_log, out_path = await asyncio.to_thread(
            auto_patch_and_repack,
            fp,
            self.output_dir,
            self.max_upload_dir_bytes,
            self.max_upload_dir_mb,
            keywords=kw_list,
        )
        if out_path:
            self._record_output(out_path)
        return msg_log

    async def tool_ipa_pack(self) -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp) or not pack_workspace_to_ipa:
            return "LỖI: Chưa có tệp nào đang chọn hoặc thiếu ipa_tools.py."
        os.makedirs(self.output_dir, exist_ok=True)
        ok, info, out_path = await asyncio.to_thread(
            pack_workspace_to_ipa, fp, self.output_dir, self.max_upload_dir_bytes
        )
        if ok and out_path:
            self._record_output(out_path)
        return info

    async def tool_apk_crack(
        self,
        keywords: list[str] | None = None,
        value: int = 1,
        scan_only: bool = False,
    ) -> str:
        fp = self._active_fp()
        if not fp or not os.path.exists(fp) or not fp.lower().endswith(".apk"):
            return "LỖI: Cần chọn tệp .apk hợp lệ trước."
        if not crack_apk_smali:
            return "LỖI: Thiếu module smali_patch.py."
        os.makedirs(self.output_dir, exist_ok=True)
        kw_list = [str(k) for k in keywords] if keywords else None
        ok, msg, out_apk = await asyncio.to_thread(
            crack_apk_smali, fp, self.output_dir, kw_list, int(value or 1), bool(scan_only)
        )
        if ok and out_apk:
            self._record_output(out_apk)
        return msg


def ipa_tools_available() -> bool:
    return unpack_ipa_workspace is not None