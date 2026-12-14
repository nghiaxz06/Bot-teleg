#!/usr/bin/env python3
"""
Bot Telegram AI nâng cấp:
  - Long-polling aiohttp, streaming edit thời gian thực (StreamBox), bộ nhớ SQLite + tự tóm tắt
  - Hỗ trợ Local Bot API (--local) tự động nhận diện giới hạn 2000 MB + stream tải tệp ra đĩa
  - Thanh tiến trình tải tệp & menu nút bấm thao tác IPA/APK/Mach-O/Agent
  - Native function calling tích hợp công cụ mổ/patch IPA & APK tự động xuất file về Telegram
"""
from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import signal
import subprocess
import sys
import time
from collections import defaultdict, deque
from typing import Any

import aiohttp

from config import PERSONAS, Config
from db import Database
from llm import LLMClient, LLMError, image_part, text_part
from tools import ToolRunner, ipa_tools_available

try:
    from ipa_tools import (
        auto_patch_and_repack,
        cleanup_ipa_artifacts,
        cleanup_upload_dir,
        deep_scan_for_keys,
        enforce_disk_budget,
        extract_ipa,
        inspect_any_file_or_archive,
        inspect_ipa_structure,
        list_workspace_files,
        pack_workspace_to_ipa,
        patch_workspace_hex_or_file,
        remove_path_safe,
        search_in_workspace,
        unpack_ipa_workspace,
    )
except Exception:  # noqa: BLE001
    auto_patch_and_repack = None  # type: ignore[assignment]
    cleanup_ipa_artifacts = None  # type: ignore[assignment]
    cleanup_upload_dir = None  # type: ignore[assignment]
    deep_scan_for_keys = None  # type: ignore[assignment]
    enforce_disk_budget = None  # type: ignore[assignment]
    extract_ipa = None  # type: ignore[assignment]
    inspect_any_file_or_archive = None  # type: ignore[assignment]
    inspect_ipa_structure = None  # type: ignore[assignment]
    list_workspace_files = None  # type: ignore[assignment]
    pack_workspace_to_ipa = None  # type: ignore[assignment]
    patch_workspace_hex_or_file = None  # type: ignore[assignment]
    remove_path_safe = None  # type: ignore[assignment]
    search_in_workspace = None  # type: ignore[assignment]
    unpack_ipa_workspace = None  # type: ignore[assignment]

try:
    from smali_patch import crack_apk as crack_apk_smali
except Exception:  # noqa: BLE001
    crack_apk_smali = None  # type: ignore[assignment]

__version__ = "2.0.0"
TG_MAX_LEN = 4096
TEXT_EXTS = {
    "txt", "md", "py", "js", "ts", "json", "csv", "log", "yaml", "yml", "ini",
    "toml", "sh", "html", "css", "xml", "sql", "c", "cpp", "h", "go", "rs",
    "java", "rb", "php", "env", "conf", "tex", "srt", "vtt", "x", "xm", "m", "mm", "plist",
}
ARCHIVE_EXTS = {"ipa", "apk", "zip", "dylib", "deb", "3105"}

log = logging.getLogger("bot")


def split_text(text: str, limit: int = TG_MAX_LEN) -> list[str]:
    text = text or ""
    if not text.strip():
        return []
    if len(text) <= limit:
        return [text]
    parts: list[str] = []
    while len(text) > limit:
        window = text[:limit]
        cut = window.rfind("\n\n")
        if cut < limit // 2:
            cut = window.rfind("\n")
        if cut < limit // 2:
            cut = window.rfind(" ")
        if cut < limit // 3:
            cut = limit
        parts.append(text[:cut].rstrip())
        text = text[cut:].lstrip()
    if text:
        parts.append(text)
    return [p for p in parts if p]


class RateLimiter:
    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> tuple[bool, int]:
        if self.limit <= 0:
            return True, 0
        now = time.time()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False, int(self.window - (now - q[0])) + 1
        q.append(now)
        return True, 0


class TelegramAPI:
    """Wrapper Bot API hỗ trợ Local Bot API (--local) và stream tải/gửi tệp lớn."""

    def __init__(
        self,
        token: str,
        api_base: str = "https://api.telegram.org",
        proxy: str = "",
        session: aiohttp.ClientSession | None = None,
    ):
        self.token = token
        self.base = api_base.rstrip("/")
        self.url = f"{self.base}/bot{token}"
        self.proxy = proxy or None
        self._session = session
        self._own_session = session is None

    def set_api_base(self, api_base: str) -> None:
        self.base = api_base.rstrip("/")
        self.url = f"{self.base}/bot{self.token}"

    async def session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=300, sock_connect=20)
            )
            self._own_session = True
        return self._session

    async def close(self) -> None:
        if self._own_session and self._session and not self._session.closed:
            await self._session.close()

    async def call(self, method: str, retries: int = 3, **params: Any) -> Any:
        params = {k: v for k, v in params.items() if v is not None}
        s = await self.session()
        last = ""
        for attempt in range(1, retries + 1):
            try:
                async with s.post(f"{self.url}/{method}", data=params, proxy=self.proxy) as r:
                    raw = await r.text()
                    try:
                        data = json.loads(raw)
                    except json.JSONDecodeError:
                        raise LLMError(f"Telegram trả về không phải JSON (HTTP {r.status}): {raw[:200]}")
                    if r.status == 429:
                        wait = int(((data.get("parameters") or {}).get("retry_after")) or 2)
                        log.warning("429 from Telegram, sleep %ss", wait)
                        await asyncio.sleep(min(wait + 0.3, 30))
                        last = f"rate limit {wait}s"
                        continue
                    if not data.get("ok"):
                        desc = data.get("description", "không rõ lỗi")
                        if "message is not modified" in desc or "query is too old" in desc:
                            return None
                        raise LLMError(f"Telegram error: {desc}")
                    return data.get("result")
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                last = f"{type(e).__name__}: {e}"
                log.warning("Telegram %s attempt %d failed: %s", method, attempt, last)
                if attempt < retries:
                    await asyncio.sleep(min(2 ** attempt, 8))
        raise LLMError(f"Gọi Telegram {method} thất bại sau {retries} lần: {last}")

    async def send(self, chat_id: int | str, text: str, **kw: Any) -> dict | None:
        parts = split_text(text)
        res = None
        reply_to = kw.pop("reply_to_message_id", None)
        disable_preview = kw.pop("disable_web_page_preview", True)
        for i, part in enumerate(parts):
            res = await self.call(
                "sendMessage",
                chat_id=chat_id,
                text=part,
                disable_web_page_preview=disable_preview,
                reply_to_message_id=reply_to if i == 0 else None,
                **kw,
            )
        return res

    async def edit(self, chat_id: int | str, message_id: int, text: str, reply_markup: str | None = None) -> None:
        with contextlib.suppress(Exception):
            await self.call(
                "editMessageText",
                chat_id=chat_id,
                message_id=message_id,
                text=text[:TG_MAX_LEN],
                disable_web_page_preview=True,
                reply_markup=reply_markup,
            )

    async def typing(self, chat_id: int | str, action: str = "typing") -> None:
        with contextlib.suppress(Exception):
            await self.call("sendChatAction", chat_id=chat_id, action=action)

    async def download(self, file_id: str) -> tuple[bytes, str]:
        info = await self.call("getFile", file_id=file_id)
        path = (info or {}).get("file_path", "")
        if not path:
            raise LLMError("Telegram không trả về file_path")
        # Nếu dùng Local Bot API (--local), file_path có thể là đường dẫn tuyệt đối trên ổ đĩa dùng chung
        if os.path.isabs(path) and os.path.isfile(path):
            with open(path, "rb") as fh:
                return fh.read(), os.path.basename(path)
        s = await self.session()
        async with s.get(f"{self.base}/file/bot{self.token}/{path}", proxy=self.proxy) as r:
            if r.status != 200:
                raise LLMError(f"Tải file từ Telegram lỗi HTTP {r.status}")
            return await r.read(), path.rsplit("/", 1)[-1]

    async def download_to_path(self, file_id: str, dest_path: str) -> int:
        """Tải stream theo từng chunk 1MB ra đĩa để không tràn RAM với file IPA/APK lớn."""
        info = await self.call("getFile", file_id=file_id)
        path = (info or {}).get("file_path", "")
        if not path:
            raise LLMError("Telegram không trả về file_path")
        os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
        if os.path.isabs(path) and os.path.isfile(path):
            total = 0
            with open(path, "rb") as src, open(dest_path, "wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
                    total += len(chunk)
            return total

        s = await self.session()
        total = 0
        async with s.get(f"{self.base}/file/bot{self.token}/{path}", proxy=self.proxy) as r:
            if r.status != 200:
                raise LLMError(f"Tải file từ Telegram lỗi HTTP {r.status}")
            with open(dest_path, "wb") as dst:
                async for chunk in r.content.iter_chunked(1024 * 1024):
                    dst.write(chunk)
                    total += len(chunk)
        return total


class AIBot:
    def __init__(self, cfg: Config, db: Database, llm: LLMClient, tools: ToolRunner, tg: TelegramAPI):
        self.cfg = cfg
        self.db = db
        self.llm = llm
        self.tools = tools
        self.tg = tg
        self.limiter = RateLimiter(cfg.rate_limit_msgs, cfg.rate_limit_window)
        self.busy: set[int] = set()
        self._bg: set[asyncio.Task] = set()
        self.me: dict[str, Any] = {}
        self.username = ""
        self.started = time.time()
        self._stop = asyncio.Event()
        self.local_api_active = False

        self.data_dir = cfg.data_dir if os.path.isdir(cfg.data_dir) or not os.path.isdir("/data") else "/data"
        self.upload_dir = os.path.join(self.data_dir, "uploads")
        self.output_dir = os.path.join(self.data_dir, "output")
        os.makedirs(self.upload_dir, exist_ok=True)
        os.makedirs(self.output_dir, exist_ok=True)
        self.chat_files_list: dict[str, list[str]] = {}

    async def start(self) -> None:
        # Nếu cấu hình Local Bot API nhưng chưa khởi động -> fallback về api.telegram.org thay vì crash
        if self.cfg.api_base != "https://api.telegram.org":
            try:
                self.me = await self.tg.call("getMe", retries=1) or {}
                self.local_api_active = True
                if self.cfg.max_upload_mb <= 50:
                    self.cfg.max_upload_mb = 2000
                log.info("Đã kết nối Local Bot API: %s (limit %s MB)", self.cfg.api_base, self.cfg.max_upload_mb)
            except Exception as e:  # noqa: BLE001
                log.warning("Local Bot API (%s) chưa phản hồi (%s) -> fallback về api.telegram.org (50 MB).", self.cfg.api_base, e)
                self.tg.set_api_base("https://api.telegram.org")
                self.local_api_active = False
                self.cfg.max_upload_mb = 50
                self.me = await self.tg.call("getMe") or {}
        else:
            self.me = await self.tg.call("getMe") or {}
            self.local_api_active = False

        if cleanup_upload_dir:
            with contextlib.suppress(Exception):
                cleanup_upload_dir(self.upload_dir, self.cfg.max_upload_dir_mb * 1024 * 1024)
                cleanup_upload_dir(self.output_dir, self.cfg.max_upload_dir_mb * 1024 * 1024)

        self.username = self.me.get("username", "")
        log.info("Đã kết nối: @%s (id=%s)", self.username, self.me.get("id"))
        with contextlib.suppress(Exception):
            await self.tg.call(
                "setMyCommands",
                commands=json.dumps(
                    [
                        {"command": "start", "description": "Khởi động & trạng thái API"},
                        {"command": "help", "description": "Hướng dẫn toàn bộ lệnh"},
                        {"command": "ipa", "description": "Mổ / quét / patch / đóng gói IPA"},
                        {"command": "apk", "description": "Decode & crack APK Android"},
                        {"command": "files", "description": "Danh sách tệp IPA/APK đang lưu"},
                        {"command": "loadfile", "description": "Nạp tệp từ ổ đĩa server"},
                        {"command": "agent", "description": "Chạy Agent tự động mổ & sửa file"},
                        {"command": "run", "description": "Chạy lệnh bash trên server"},
                        {"command": "clear", "description": "Xoá bộ nhớ hội thoại"},
                        {"command": "model", "description": "Xem/đổi model AI"},
                        {"command": "models", "description": "Danh sách model khả dụng"},
                        {"command": "persona", "description": "Đổi tính cách bot"},
                        {"command": "stats", "description": "Thống kê sử dụng hôm nay"},
                    ],
                    ensure_ascii=False,
                ),
            )

    def stop(self) -> None:
        self._stop.set()

    async def run_polling(self) -> None:
        offset = 0
        backoff = 1
        while not self._stop.is_set():
            try:
                updates = (
                    await self.tg.call(
                        "getUpdates",
                        offset=offset or None,
                        timeout=25,
                        allowed_updates=json.dumps(["message", "edited_message", "callback_query"]),
                        retries=1,
                    )
                    or []
                )
                backoff = 1
                for upd in updates:
                    offset = max(offset, upd.get("update_id", 0) + 1)
                    try:
                        await self.handle_update(upd)
                    except Exception:  # noqa: BLE001
                        log.exception("handle_update failed")
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001
                log.error("Polling lỗi: %s - thử lại sau %ss", e, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 30)

    # -------------------------------------------------------------- dispatch
    async def handle_update(self, update: dict) -> None:
        if "callback_query" in update:
            await self.handle_callback(update["callback_query"])
            return

        msg = update.get("message") or update.get("edited_message")
        if not msg:
            return
        if msg.get("chat", {}).get("type") == "channel":
            return
        chat_id = msg["chat"]["id"]
        if not self.authorized(msg):
            with contextlib.suppress(Exception):
                await self.tg.send(chat_id, "⛔ Bạn không có quyền dùng bot này.")
            return
        if msg["chat"].get("type") in ("group", "supergroup") and self.cfg.reply_in_group_only_when_mentioned:
            if not self._mentioned(msg):
                return
        if chat_id in self.busy:
            with contextlib.suppress(Exception):
                await self.tg.send(chat_id, "⏳ Con đang xử lý tin trước, đợi con xíu nha爸爸~")
            return

        text = (msg.get("text") or msg.get("caption") or "").strip()
        if text.startswith("/"):
            await self.handle_command(msg, text)
            return

        # Nếu gửi file archive/binary (.ipa, .apk, .zip, .dylib...) -> tải vào uploads + hiện progress UI
        doc = msg.get("document")
        if doc:
            fname = os.path.basename(doc.get("file_name") or "file")
            ext = fname.rsplit(".", 1)[-1].lower() if "." in fname else ""
            if ext in ARCHIVE_EXTS:
                ok_file = await self._handle_archive_upload(msg, doc, fname)
                if not ok_file or not text:
                    return

        if not text and not self._has_media(msg):
            with contextlib.suppress(Exception):
                await self.tg.send(chat_id, "Con chưa hiểu đầu vào này. Gửi chữ, ảnh hoặc file cho con nhé爸爸~")
            return

        self.busy.add(chat_id)
        try:
            await self.answer(msg, text)
        except LLMError as e:
            log.error("LLM error: %s", e)
            with contextlib.suppress(Exception):
                await self.tg.send(chat_id, f"⚠️ {e}")
        except Exception as e:  # noqa: BLE001
            log.exception("answer failed")
            with contextlib.suppress(Exception):
                await self.tg.send(chat_id, f"⚠️ Lỗi không mong muốn: {type(e).__name__}: {e}")
        finally:
            self.busy.discard(chat_id)

    def _register_file(self, key: str, filepath: str, max_keep: int = 5) -> list[str]:
        items = [p for p in self.chat_files_list.get(key, []) if p != filepath and os.path.exists(p)]
        items.append(filepath)
        while len(items) > max_keep:
            old = items.pop(0)
            if old != self.tools.active_files.get(key):
                if cleanup_ipa_artifacts:
                    cleanup_ipa_artifacts(old, keep_workspaces=False)
                if remove_path_safe:
                    remove_path_safe(old)
        self.chat_files_list[key] = items
        self.tools.active_files[key] = filepath
        return items

    async def _handle_archive_upload(self, msg: dict, doc: dict, name: str) -> bool:
        chat_id = msg["chat"]["id"]
        key = self._chat_key(msg)
        limit_mb = self.cfg.max_upload_mb
        limit_bytes = limit_mb * 1024 * 1024
        file_size = int(doc.get("file_size") or 0)
        sz_mb = file_size / (1024 * 1024)

        if file_size and file_size > limit_bytes:
            warn_text = (
                f"⚠️ File {sz_mb:.1f} MB cần Local Bot API server (--local) mới nhận được trực tiếp qua Telegram!"
                if not self.local_api_active
                else f"⚠️ File {sz_mb:.1f} MB vượt quá giới hạn {limit_mb} MB của Local Bot API."
            )
            await self.tg.send(chat_id, warn_text)
            return False

        sent = await self.tg.send(
            chat_id,
            f"⏳ Đang nhận {name}...\n[████░░░░░░░░░░░░░░░░] {sz_mb:.1f} MB",
        )
        mid = (sent or {}).get("message_id")
        try:
            if mid:
                await self.tg.edit(
                    chat_id,
                    mid,
                    f"⏳ Đang nhận {name}...\n[████████████░░░░░░░░] {sz_mb:.1f} MB",
                )
            dest_path = os.path.join(self.upload_dir, f"{chat_id}_{int(time.time())}_{name}")
            written = await self.tg.download_to_path(doc["file_id"], dest_path)
            if enforce_disk_budget:
                await asyncio.to_thread(
                    enforce_disk_budget,
                    self.upload_dir,
                    self.cfg.max_upload_dir_mb * 1024 * 1024,
                    [dest_path],
                )
            kept = self._register_file(key, dest_path)
            real_mb = (written or os.path.getsize(dest_path)) / (1024 * 1024)

            markup = json.dumps(
                {
                    "inline_keyboard": [
                        [{"text": "🤖 Chạy Agent mổ & xử lý file", "callback_data": "action_agent"}],
                        [{"text": "🔍 Soi cấu trúc tệp", "callback_data": "action_inspect"}],
                        [{"text": "🛠 Auto Patch & Xuất IPA", "callback_data": "action_patch"}],
                        [{"text": "🔑 Quét tìm Key/URL", "callback_data": "action_scan"}],
                        [{"text": "❌ Hủy tệp hiện tại", "callback_data": "action_cancel"}],
                    ]
                },
                ensure_ascii=False,
            )
            done_text = (
                f"⏳ Đã nhận {name} ({real_mb:.1f} MB, giữ {len(kept)} tệp)\n"
                f"[████████████████████] {real_mb:.1f} MB\n\n"
                f"⚡ Nhận tệp thành công! Chọn thao tác:"
            )
            if mid:
                await self.tg.edit(chat_id, mid, done_text, reply_markup=markup)
            else:
                await self.tg.send(chat_id, done_text, reply_markup=markup)
            return True
        except Exception as e:  # noqa: BLE001
            err_msg = f"❌ Lỗi tải tệp {name}: {e}"
            if mid:
                await self.tg.edit(chat_id, mid, err_msg)
            else:
                await self.tg.send(chat_id, err_msg)
            return False

    async def handle_callback(self, query: dict) -> None:
        qid = query.get("id")
        msg = query.get("message") or {}
        chat_id = (msg.get("chat") or {}).get("id")
        mid = msg.get("message_id")
        user = query.get("from") or {}
        if not chat_id:
            return
        if not self.authorized({"from": user}):
            with contextlib.suppress(Exception):
                await self.tg.call("answerCallbackQuery", callback_query_id=qid, text="Chỉ admin mới dùng được.", show_alert=True)
            return
        with contextlib.suppress(Exception):
            await self.tg.call("answerCallbackQuery", callback_query_id=qid)

        key = str(chat_id)
        action = query.get("data", "")
        filepath = self.tools.active_files.get(key, "")

        if action == "action_cancel":
            if filepath:
                if cleanup_ipa_artifacts:
                    await asyncio.to_thread(cleanup_ipa_artifacts, filepath, False)
                if remove_path_safe:
                    await asyncio.to_thread(remove_path_safe, filepath)
            remain = [p for p in self.chat_files_list.get(key, []) if p != filepath and os.path.exists(p)]
            self.chat_files_list[key] = remain
            if remain:
                self.tools.active_files[key] = remain[-1]
                if mid:
                    await self.tg.edit(chat_id, mid, f"Đã bỏ tệp cũ, đang chọn: {os.path.basename(remain[-1])}")
            else:
                self.tools.active_files.pop(key, None)
                if mid:
                    await self.tg.edit(chat_id, mid, "Đã hủy tệp hiện tại.")
            return

        if not filepath or not os.path.exists(filepath):
            if mid:
                await self.tg.edit(chat_id, mid, "⚠️ Không tìm thấy tệp trên server.")
            return

        fname = os.path.basename(filepath)
        if action == "action_agent":
            fake_msg = {"chat": {"id": chat_id, "type": "private"}, "from": user}
            await self.answer(
                fake_msg,
                f"Hãy giải nén tệp `{fname}` đang chọn, quét tìm toàn bộ hàm/chuỗi kiểm tra key, VIP, license và báo cáo chi tiết cho anh.",
            )
        elif action == "action_inspect":
            if not inspect_any_file_or_archive:
                await self.tg.send(chat_id, "⚠️ Thiếu module ipa_tools.py trên server.")
                return
            if mid:
                await self.tg.edit(chat_id, mid, f"🔍 Đang soi cấu trúc `{fname}`...")
            report = await asyncio.to_thread(inspect_any_file_or_archive, filepath)
            await self.tg.send(chat_id, report)
        elif action == "action_patch":
            if not filepath.lower().endswith(".ipa") or not auto_patch_and_repack:
                await self.tg.send(chat_id, "⚠️ Auto Patch IPA chỉ áp dụng cho file `.ipa`.")
                return
            if mid:
                await self.tg.edit(chat_id, mid, f"🛠 Đang Auto Patch & đóng gói lại `{fname}`...")
            msg_log, out_path = await asyncio.to_thread(
                auto_patch_and_repack,
                filepath,
                self.output_dir,
                self.cfg.max_upload_dir_mb * 1024 * 1024,
                self.cfg.max_upload_dir_mb,
            )
            await self.tg.send(chat_id, msg_log)
            if out_path and os.path.exists(out_path):
                await self._send_file_path(chat_id, out_path, "IPA đã patch và đóng gói lại.")
        elif action == "action_scan":
            if not filepath.lower().endswith(".ipa") or not extract_ipa or not deep_scan_for_keys:
                await self.tg.send(chat_id, "⚠️ Quét sâu chỉ áp dụng cho file `.ipa`.")
                return
            if mid:
                await self.tg.edit(chat_id, mid, f"🔑 Đang quét chuỗi Key/URL trong `{fname}`...")
            extract_dir, err = await asyncio.to_thread(extract_ipa, filepath)
            if not extract_dir:
                await self.tg.send(chat_id, f"❌ Lỗi giải nén: {err}")
                return
            scan_out = await asyncio.to_thread(deep_scan_for_keys, extract_dir)
            await self.tg.send(chat_id, scan_out)

    def authorized(self, msg: dict) -> bool:
        if self.cfg.allow_all and not self.cfg.admin_ids:
            return True
        uid = (msg.get("from") or {}).get("id")
        return uid in self.cfg.admin_ids

    def _mentioned(self, msg: dict) -> bool:
        if self.username and f"@{self.username}".lower() in (msg.get("text") or "").lower():
            return True
        reply = msg.get("reply_to_message") or {}
        return bool(reply and (reply.get("from") or {}).get("id") == self.me.get("id"))

    def _has_media(self, msg: dict) -> bool:
        return bool(msg.get("photo") or msg.get("document") or msg.get("voice") or msg.get("audio"))

    @staticmethod
    def _chat_key(msg: dict) -> str:
        return str(msg["chat"]["id"])

    # -------------------------------------------------------------- settings
    def settings_for(self, chat_id: str) -> dict[str, Any]:
        s = self.db.get_settings(chat_id)
        return {
            "model": s.get("model") or self.cfg.model,
            "temperature": self.cfg.temperature if s.get("temperature") is None else float(s["temperature"]),
            "system": s.get("system") or "",
            "persona": s.get("persona") or self.cfg.persona_default,
            "stream": self.cfg.stream if s.get("stream") is None else bool(s["stream"]),
        }

    def build_system_prompt(self, chat_id: str, settings: dict | None = None) -> str:
        s = settings or self.settings_for(chat_id)
        persona = PERSONAS.get(s["persona"], PERSONAS.get(self.cfg.persona_default, PERSONAS["con gái"]))
        active_fp = self.tools.active_files.get(chat_id, "")
        file_note = ""
        if active_fp and os.path.exists(active_fp):
            sz_mb = os.path.getsize(active_fp) / (1024 * 1024)
            file_note = f"\n- Tệp đang được chọn trong phiên: `{os.path.basename(active_fp)}` ({sz_mb:.1f} MB). Bạn có thể gọi trực tiếp các tool `ipa_*`, `macho_scan`, `apk_crack` để xử lý tệp này."
        extra = (
            "\n\n# Quy tắc trả lời\n"
            "- Luôn trả lời bằng ngôn ngữ người dùng đang dùng.\n"
            "- Trả lời thẳng, có cấu trúc, không xã giao rỗng.\n"
            "- Code phải để trong ```code block``` kèm cách chạy.\n"
            "- Nếu cần dữ liệu mới/tính toán/mổ file, hãy gọi tool thay vì đoán.\n"
            f"- Hôm nay là {time.strftime('%Y-%m-%d %H:%M %Z')}.\n"
            f"- Bot: @{self.username}, phiên bản {__version__}."
            f"{file_note}"
        )
        custom = f"\n\n# Chỉ định riêng của người dùng\n{s['system']}" if s.get("system") else ""
        return persona + custom + extra

    def build_messages(
        self,
        chat_id: str,
        user_text: str,
        images: list[bytes] | None = None,
        settings: dict | None = None,
    ) -> list[dict]:
        s = settings or self.settings_for(chat_id)
        msgs: list[dict] = [{"role": "system", "content": self.build_system_prompt(chat_id, s)}]

        summary = self.db.get_summary(chat_id)
        if summary.strip():
            msgs.append(
                {
                    "role": "system",
                    "content": "[Tóm tắt các trao đổi cũ hơn - dùng làm ngữ cảnh, không nhắc lại nguyên văn]\n"
                    + summary.strip(),
                }
            )

        history = self.db.recent(chat_id, self.cfg.max_context_messages)
        budget = self.cfg.max_context_chars
        picked: list[dict] = []
        for m in reversed(history):
            cost = len(m["content"])
            if picked and cost > budget:
                break
            picked.append({"role": m["role"], "content": m["content"]})
            budget -= cost
        msgs.extend(reversed(picked))

        content: Any = user_text or "(người dùng gửi media không kèm chữ)"
        if images:
            parts = [text_part(content)] + [image_part(b) for b in images]
            content = parts
        msgs.append({"role": "user", "content": content})
        return msgs

    # ---------------------------------------------------------------- answer
    async def answer(self, msg: dict, user_text: str, max_rounds_override: int | None = None) -> None:
        chat_id = msg["chat"]["id"]
        key = self._chat_key(msg)
        ok, wait = self.limiter.allow(key)
        if not ok:
            await self.tg.send(chat_id, f"🐢 Chậm lại chút nha爸爸, thử lại sau {wait}s.")
            return

        attachments = await self._collect_attachments(msg)
        prompt_text = attachments["prompt_text"] if attachments["prompt_text"] else user_text

        settings = self.settings_for(key)
        images = attachments["images"]
        model = settings["model"]
        if images and self.cfg.vision_model:
            model = self.cfg.vision_model

        self.db.add_message(key, "user", prompt_text)
        await self.tg.typing(chat_id)

        messages = self.build_messages(key, prompt_text, images=images, settings=settings)
        self.tools.current_chat_id = key
        self.tools.produced_files.pop(key, None)

        answer_text = await self._run_llm_loop(
            chat_id,
            messages,
            model,
            settings["temperature"],
            settings["stream"],
            max_rounds_override=max_rounds_override,
        )
        if not answer_text.strip():
            answer_text = "(model trả về rỗng - thử lại hoặc đổi model bằng /model)"
        self.db.add_message(key, "assistant", answer_text, {"model": model, "chars": len(answer_text)})
        self.db.bump_usage(key, sum(len(str(m.get("content", ""))) for m in messages), len(answer_text))

        # Gửi các file .ipa/.apk mới được tool tạo ra trong phiên chạy
        for out_fp in self.tools.produced_files.pop(key, []):
            if os.path.exists(out_fp):
                await self._send_file_path(chat_id, out_fp, f"📦 Xuất file: {os.path.basename(out_fp)}")

        self._spawn(self._maybe_summarize(key))

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self._bg.add(t)
        t.add_done_callback(self._bg.discard)
        return t

    async def wait_background(self, timeout: float = 20) -> None:
        if not self._bg:
            return
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(asyncio.gather(*list(self._bg), return_exceptions=True), timeout)

    async def _run_llm_loop(
        self,
        chat_id: int,
        messages: list[dict],
        model: str,
        temperature: float,
        stream: bool,
        max_rounds_override: int | None = None,
    ) -> str:
        key = str(chat_id)
        has_active_file = bool(self.tools.active_files.get(key))
        specs = self.tools.specs(include_re_tools=has_active_file)
        max_rounds = max_rounds_override or self.cfg.max_tool_rounds

        box = StreamBox(self.tg, chat_id, stream, self.cfg.stream_edit_interval)
        final_text = ""
        notes: list[str] = []
        try:
            for round_no in range(1, max_rounds + 2):
                await box.reset()
                res = await self.llm.complete(
                    messages,
                    model=model,
                    temperature=temperature,
                    max_tokens=self.cfg.max_tokens,
                    tools=specs or None,
                    stream=stream,
                    on_delta=box.on_delta if stream else None,
                )

                if not res.tool_calls:
                    final_text = res.text.strip()
                    await box.finish(final_text, notes)
                    return final_text

                messages.append(
                    {
                        "role": "assistant",
                        "content": res.text or None,
                        "tool_calls": res.tool_calls,
                    }
                )
                for tc in res.tool_calls:
                    fn = tc.get("function") or {}
                    name = fn.get("name", "")
                    args_raw = fn.get("arguments") or "{}"
                    await box.notify(f"🔧 đang gọi `{name}` …")
                    self.tools.current_chat_id = key
                    out = await self.tools.run(name, args_raw)
                    notes.append(f"{name}({args_raw[:120]}) -> {out[:160]}")
                    messages.append({"role": "tool", "tool_call_id": tc.get("id", ""), "content": out})
                if round_no >= max_rounds:
                    await box.notify("⚠️ Đạt giới hạn số lượt gọi tool.")
                    break

            if not final_text:
                await box.reset()
                res = await self.llm.complete(
                    messages,
                    model=model,
                    temperature=temperature,
                    max_tokens=self.cfg.max_tokens,
                    tools=None,
                    stream=stream,
                    on_delta=box.on_delta if stream else None,
                )
                final_text = res.text.strip()
            await box.finish(final_text, notes)
            return final_text
        except Exception as e:  # noqa: BLE001
            await box.fail(f"⚠️ {e}")
            raise

    async def _collect_attachments(self, msg: dict) -> dict[str, Any]:
        images: list[bytes] = []
        extra: list[str] = []
        max_bytes = self.cfg.max_upload_mb * 1024 * 1024
        caption = (msg.get("caption") or msg.get("text") or "").strip()

        for ph in (msg.get("photo") or [])[-1:]:
            try:
                data, _ = await self.tg.download(ph["file_id"])
                if len(data) <= max_bytes:
                    images.append(data)
            except Exception as e:  # noqa: BLE001
                extra.append(f"[không tải được ảnh: {e}]")

        doc = msg.get("document")
        if doc:
            name = doc.get("file_name", "file")
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            mime = doc.get("mime_type", "")
            if ext in ARCHIVE_EXTS:
                pass
            elif doc.get("file_size", 0) > max_bytes:
                extra.append(f"[file {name} quá {self.cfg.max_upload_mb}MB nên bỏ qua]")
            elif ext in TEXT_EXTS or mime.startswith("text/"):
                try:
                    data, _ = await self.tg.download(doc["file_id"])
                    body = data.decode("utf-8", errors="replace")[:60000]
                    extra.append(f"[FILE ĐÍNH KÈM: {name} ({len(data)} byte)]\n```\n{body}\n```")
                except Exception as e:  # noqa: BLE001
                    extra.append(f"[không đọc được file {name}: {e}]")
            else:
                extra.append(f"[người dùng gửi file {name} ({mime}) - định dạng chưa hỗ trợ đọc]")

        voice = msg.get("voice") or msg.get("audio")
        if voice and voice.get("file_id"):
            try:
                data, name = await self.tg.download(voice["file_id"])
                if len(data) <= max_bytes:
                    transcript = await self._transcribe(data, name)
                    if transcript:
                        extra.append(f"[NỘI DUNG GHI ÂM CỦA NGƯỜI DÙNG]\n{transcript[:8000]}")
                    else:
                        extra.append("[người dùng gửi ghi âm nhưng không phiên âm được]")
            except Exception as e:  # noqa: BLE001
                log.warning("voice fetch failed: %s", e)

        prompt_text = caption
        if extra:
            prompt_text = (caption + "\n\n" if caption else "") + "\n\n".join(extra)
        return {"images": images, "prompt_text": prompt_text.strip()}

    async def _transcribe(self, data: bytes, filename: str) -> str:
        s = await self.llm.session()
        form = aiohttp.FormData()
        form.add_field("file", data, filename=filename or "voice.ogg")
        form.add_field("model", "whisper-1")
        try:
            async with s.post(f"{self.llm.base_url}/audio/transcriptions", data=form, proxy=self.llm.proxy) as r:
                if r.status != 200:
                    return ""
                obj = await r.json()
                return (obj.get("text") or "").strip()
        except Exception:  # noqa: BLE001
            return ""

    async def _maybe_summarize(self, chat_id: str) -> None:
        try:
            total = self.db.count_messages(chat_id)
            if total <= self.cfg.summarize_after:
                return
            keep = max(16, self.cfg.max_context_messages // 2)
            old = self.db.recent(chat_id, total)[:-keep] if total > keep else []
            if not old:
                return
            transcript = "\n".join(f"{m['role']}: {m['content'][:1500]}" for m in old[-80:])
            prev = self.db.get_summary(chat_id)
            prompt = [
                {
                    "role": "system",
                    "content": "Bạn là bộ nén ngữ cảnh. Hãy viết bản tóm tắt ngắn gọn, giữ lại: "
                    "thông tin cá nhân/sở thích người dùng, quyết định đã chốt, yêu cầu còn treo, "
                    "dữ liệu/số liệu quan trọng, ngôn ngữ đang dùng. KHÔNG thêm bình luận.",
                },
                {
                    "role": "user",
                    "content": (f"Tóm tắt cũ:\n{prev[:1500]}\n\n" if prev.strip() else "")
                    + f"Hội thoại cần nén:\n{transcript[:16000]}\n\n"
                    + f"Viết tóm tắt hợp nhất (tối đa {self.cfg.summary_max_chars} ký tự):",
                },
            ]
            res = await self.llm.complete(
                prompt, model=self.cfg.model, temperature=0.2, max_tokens=800, tools=None, stream=False
            )
            summary = res.text.strip()
            if summary:
                self.db.set_summary(chat_id, summary[: self.cfg.summary_max_chars])
                keep_ids = self.db.ids_range(chat_id, keep)
                self.db.delete_older(chat_id, keep_ids)
                log.info("Đã tóm tắt hội thoại %s: %d tin cũ -> %d ký tự", chat_id, len(old), len(summary))
        except Exception:  # noqa: BLE001
            log.exception("summarize failed")

    # -------------------------------------------------------------- commands
    async def handle_command(self, msg: dict, text: str) -> None:
        chat_id = msg["chat"]["id"]
        key = self._chat_key(msg)
        head, _, rest = text.partition(" ")
        cmd = head.split("@")[0].lower().lstrip("/")
        arg = rest.strip()
        me_id = self.me.get("id")

        if cmd in ("start", "help"):
            api_status = f"Local (`{self.tg.base}`)" if self.local_api_active else "Mặc định (`api.telegram.org`)"
            header = f"📡 Bot API: {api_status} | Giới hạn tải file: `{self.cfg.max_upload_mb} MB`\n\n"
            await self.tg.send(chat_id, header + HELP_TEXT.format(bot=f"@{self.username}", me=me_id))
            return
        if cmd == "ping":
            t0 = time.time()
            await self.tg.send(
                chat_id,
                f"🏓 pong — {int((time.time() - t0) * 1000)}ms | "
                f"uptime {int(time.time() - self.started)}s | model `{self.settings_for(key)['model']}` | "
                f"limit `{self.cfg.max_upload_mb}MB`",
            )
            return
        if cmd == "id":
            uid = (msg.get("from") or {}).get("id")
            await self.tg.send(chat_id, f"🆔 chat_id = `{key}`\nuser_id = `{uid}`")
            return
        if cmd in ("clear", "new", "reset"):
            n = self.db.clear(key)
            await self.tg.send(chat_id, f"🧹 Đã xoá {n} tin trong bộ nhớ. Mình bắt đầu lại nha爸爸~")
            return
        if cmd == "history":
            n = min(int(arg), 40) if arg.isdigit() else 10
            rows = self.db.recent(key, n)
            if not rows:
                await self.tg.send(chat_id, "Trống trơn à, nói gì với con đi爸爸.")
                return
            lines = [f"📜 {len(rows)} tin gần nhất:"]
            for m in rows:
                who = "🧑" if m["role"] == "user" else "🤖"
                lines.append(f"{who} {m['content'][:300]}")
            await self.tg.send(chat_id, "\n\n".join(lines))
            return
        if cmd == "export":
            rows = self.db.recent(key, 5000)
            body = [
                f"# Hội thoại export {time.strftime('%Y-%m-%d %H:%M')}",
                f"Tóm tắt ngữ cảnh: {self.db.get_summary(key)[:2000]}",
                "",
            ]
            for m in rows:
                body.append(f"## {m['role']}\n{m['content']}\n")
            await self._send_document(chat_id, "\n".join(body).encode("utf-8"), f"chat_{key}.md", "text/markdown")
            return
        if cmd == "stats":
            u = self.db.usage_today(key)
            s = self.settings_for(key)
            await self.tg.send(
                chat_id,
                "📊 Hôm nay:\n"
                f"- Số lượt hỏi: {u['requests']}\n"
                f"- Ký tự gửi lên model: {u['prompt_ch']:,}\n"
                f"- Ký tự model trả về: {u['output_ch']:,}\n"
                f"- Tin trong bộ nhớ: {self.db.count_messages(key)}\n"
                f"- Model: `{s['model']}` | temperature: {s['temperature']} | "
                f"stream: {'bật' if s['stream'] else 'tắt'}\n"
                f"- Persona: {s['persona']} | API limit: {self.cfg.max_upload_mb} MB",
            )
            return
        if cmd == "model":
            if not arg:
                await self.tg.send(
                    chat_id,
                    f"Model hiện tại: `{self.settings_for(key)['model']}`\nĐổi bằng: /model <tên> — xem /models",
                )
                return
            self.db.set_setting(key, "model", arg)
            await self.tg.send(chat_id, f"✅ Đã đổi model thành `{arg}`")
            return
        if cmd == "models":
            try:
                lst = await self.llm.models()
                cur = self.settings_for(key)["model"]
                if not lst:
                    await self.tg.send(chat_id, "Nhà cung cấp không trả về danh sách model.")
                    return
                marked = [f"{'➤ ' if m == cur else '• '}`{m}`" for m in lst[:60]]
                await self.tg.send(chat_id, f"🧠 {len(lst)} model khả dụng:\n" + "\n".join(marked))
            except LLMError as e:
                await self.tg.send(chat_id, f"⚠️ {e}")
            return
        if cmd == "persona":
            names = list(PERSONAS)
            if not arg:
                cur = self.settings_for(key)["persona"]
                await self.tg.send(
                    chat_id,
                    "🎭 Persona khả dụng: "
                    + ", ".join(f"`{n}`" for n in names)
                    + f"\nĐang dùng: `{cur}`\nĐổi: /persona <tên>",
                )
                return
            if arg not in PERSONAS:
                await self.tg.send(chat_id, f"Không có persona `{arg}`. Chọn: {', '.join(names)}")
                return
            self.db.set_setting(key, "persona", arg)
            await self.tg.send(chat_id, f"✅ Đã chuyển sang persona `{arg}`:\n{PERSONAS[arg][:300]}")
            return
        if cmd == "system":
            if arg.lower() in ("-", "clear", "off"):
                self.db.set_setting(key, "system", "")
                await self.tg.send(chat_id, "✅ Đã bỏ system prompt riêng.")
                return
            if not arg:
                cur = self.settings_for(key)["system"]
                await self.tg.send(
                    chat_id,
                    f"System prompt riêng hiện tại:\n{cur or '(trống)'}\nĐặt: /system <nội dung> | Xoá: /system clear",
                )
                return
            self.db.set_setting(key, "system", arg[:4000])
            await self.tg.send(chat_id, "✅ Đã lưu system prompt riêng cho chat này.")
            return
        if cmd == "temperature":
            try:
                val = float(arg)
                assert 0 <= val <= 2
            except (ValueError, AssertionError):
                await self.tg.send(chat_id, "Cú pháp: /temperature 0.7 (0 = chính xác, 2 = bay bổng)")
                return
            self.db.set_setting(key, "temperature", val)
            await self.tg.send(chat_id, f"✅ temperature = {val}")
            return
        if cmd == "stream":
            on = arg.lower() in ("on", "1", "true", "bật", "")
            self.db.set_setting(key, "stream", 1 if on else 0)
            await self.tg.send(chat_id, f"✅ Stream (gõ chữ trực tiếp): {'BẬT' if on else 'TẮT'}")
            return

        # ---------------- Lệnh quản lý tệp & reverse-engineering ----------------
        if cmd == "loadfile":
            if not arg:
                await self.tg.send(chat_id, "Cú pháp: `/loadfile <đường_dẫn_trên_server>`")
                return
            if not os.path.isfile(arg):
                await self.tg.send(chat_id, f"❌ Không tìm thấy tệp: `{arg}`")
                return
            kept = self._register_file(key, arg)
            sz_mb = os.path.getsize(arg) / (1024 * 1024)
            await self.tg.send(
                chat_id,
                f"✅ Đã chọn `{os.path.basename(arg)}` (`{sz_mb:.1f} MB`, giữ `{len(kept)}` tệp).",
            )
            return

        if cmd == "files":
            items = [p for p in self.chat_files_list.get(key, []) if os.path.exists(p)]
            self.chat_files_list[key] = items
            if not items:
                await self.tg.send(chat_id, "Chưa có tệp nào trong phiên. Gửi tệp đính kèm hoặc dùng `/loadfile`.")
                return
            if arg.isdigit():
                idx = int(arg) - 1
                if 0 <= idx < len(items):
                    self.tools.active_files[key] = items[idx]
                    await self.tg.send(chat_id, f"✅ Đã chọn `#{idx + 1}`: `{os.path.basename(items[idx])}`")
                    return
            active = self.tools.active_files.get(key)
            lines = ["📂 Danh sách tệp trong phiên (`/files <stt>` để chọn):\n"]
            for i, fp in enumerate(items, start=1):
                mark = " *(đang chọn)*" if fp == active else ""
                sz_mb = os.path.getsize(fp) / (1024 * 1024)
                lines.append(f"{i}. `{os.path.basename(fp)}` (`{sz_mb:.1f} MB`){mark}")
            await self.tg.send(chat_id, "\n".join(lines))
            return

        if cmd == "agent":
            if not arg:
                await self.tg.send(chat_id, "Cú pháp: `/agent <mục_tiêu_xử_lý>`")
                return
            self.busy.add(chat_id)
            try:
                await self.answer(msg, arg, max_rounds_override=25)
            finally:
                self.busy.discard(chat_id)
            return

        if cmd == "ipa":
            fp = self.tools.active_files.get(key, "")
            if not fp or not os.path.exists(fp):
                await self.tg.send(chat_id, "Chưa có tệp nào đang chọn. Gửi file `.ipa`/`.zip` hoặc dùng `/loadfile`.")
                return
            parts = arg.split()
            sub = parts[0].lower() if parts else "help"
            self.tools.current_chat_id = key
            if sub == "unpack":
                await self.tg.send(chat_id, await self.tools.tool_ipa_unpack())
            elif sub == "ls":
                await self.tg.send(chat_id, await self.tools.tool_ipa_list_files(parts[1] if len(parts) > 1 else ""))
            elif sub == "grep" and len(parts) >= 2:
                await self.tg.send(chat_id, await self.tools.tool_ipa_search_text(" ".join(parts[1:])))
            elif sub == "patch_hex" and len(parts) >= 4:
                await self.tg.send(chat_id, await self.tools.tool_ipa_patch_hex(parts[1], parts[2], parts[3]))
            elif sub == "scan":
                kws = [p.strip() for p in parts[1].split(",") if p.strip()] if len(parts) > 1 else None
                await self.tg.send(chat_id, await self.tools.tool_macho_scan(kws))
            elif sub == "patch":
                kws = [p.strip() for p in parts[1].split(",") if p.strip()] if len(parts) > 1 else None
                await self.tg.send(chat_id, await self.tools.tool_ipa_auto_patch(kws))
                for out_fp in self.tools.produced_files.pop(key, []):
                    await self._send_file_path(chat_id, out_fp, "IPA đã auto-patch và đóng gói lại.")
            elif sub == "pack":
                await self.tg.send(chat_id, await self.tools.tool_ipa_pack())
                for out_fp in self.tools.produced_files.pop(key, []):
                    await self._send_file_path(chat_id, out_fp, "IPA đã đóng gói lại từ workspace.")
            elif sub == "clean" and cleanup_ipa_artifacts:
                cleaned = await asyncio.to_thread(cleanup_ipa_artifacts, fp, False)
                await self.tg.send(chat_id, f"🧹 Đã dọn workspace tạm: `{', '.join(cleaned) or 'không có'}`")
            else:
                await self.tg.send(
                    chat_id,
                    "**Lệnh `/ipa`:**\n"
                    "- `/ipa unpack` — giải nén vào workspace\n"
                    "- `/ipa ls [.dylib|.plist]` — liệt kê file\n"
                    "- `/ipa grep <từ_khóa>` — tìm chuỗi\n"
                    "- `/ipa scan [kw1,kw2]` — quét Mach-O tìm hàm check key + sinh Frida\n"
                    "- `/ipa patch [kw1,kw2]` — auto patch Mach-O & xuất IPA\n"
                    "- `/ipa patch_hex <rel_path> <old_hex> <new_hex>` — patch hex\n"
                    "- `/ipa pack` — đóng gói lại workspace thành `.ipa`\n"
                    "- `/ipa clean` — xóa thư mục tạm",
                )
            return

        if cmd == "apk":
            fp = self.tools.active_files.get(key, "")
            if not fp or not os.path.exists(fp) or not fp.lower().endswith(".apk"):
                await self.tg.send(chat_id, "Chưa có tệp `.apk` đang chọn.")
                return
            scan_only = any(a in ("scan", "--scan", "-s") for a in arg.split())
            kws = [p.strip() for p in arg.replace("scan", "").split(",") if p.strip()] or None
            self.tools.current_chat_id = key
            await self.tg.send(chat_id, "⏳ Đang xử lý APK...")
            out = await self.tools.tool_apk_crack(keywords=kws, value=1, scan_only=scan_only)
            await self.tg.send(chat_id, out)
            for out_fp in self.tools.produced_files.pop(key, []):
                await self._send_file_path(chat_id, out_fp, "APK đã crack & ký lại.")
            return

        if cmd == "theos":
            if not self.tools.theos_sim:
                await self.tg.send(chat_id, "⚠️ Thiếu module theos_sim.py trên server.")
                return
            if not arg:
                await self.tg.send(chat_id, "Cú pháp: `/theos init <TênTweak> [bundle_id]` | `/theos make` | `/theos ls`")
                return
            out = await asyncio.to_thread(self.tools.theos_sim.run_command, int(chat_id), arg)
            await self.tg.send(chat_id, f"```text\n{out[:3800]}\n```")
            return

        if cmd == "run":
            if not arg:
                await self.tg.send(chat_id, "Cú pháp: `/run <lệnh_bash>`")
                return
            res = await asyncio.to_thread(
                subprocess.run, arg, shell=True, capture_output=True, text=True, timeout=60
            )
            out = (res.stdout.strip() + "\n" + res.stderr.strip()).strip() or "(không có output)"
            await self.tg.send(chat_id, f"```bash\n{out[:3800]}\n```")
            return

        await self.tg.send(chat_id, f"Lệnh `/{cmd}` chưa có. Gõ /help để xem danh sách.")

    async def _send_document(self, chat_id: int, data: bytes, filename: str, mime: str) -> None:
        s = await self.tg.session()
        form = aiohttp.FormData()
        form.add_field("chat_id", str(chat_id))
        form.add_field("document", data, filename=filename, content_type=mime)
        try:
            async with s.post(f"{self.tg.url}/sendDocument", data=form, proxy=self.tg.proxy) as r:
                obj = await r.json(content_type=None)
                if not obj.get("ok"):
                    raise LLMError(obj.get("description", "sendDocument failed"))
        except LLMError:
            raise
        except Exception as e:  # noqa: BLE001
            raise LLMError(f"Gửi file thất bại: {e}") from e

    async def _send_file_path(self, chat_id: int, filepath: str, caption: str = "") -> None:
        s = await self.tg.session()
        form = aiohttp.FormData()
        form.add_field("chat_id", str(chat_id))
        if caption:
            form.add_field("caption", caption)
        with open(filepath, "rb") as fh:
            form.add_field("document", fh, filename=os.path.basename(filepath))
            async with s.post(f"{self.tg.url}/sendDocument", data=form, proxy=self.tg.proxy) as r:
                obj = await r.json(content_type=None)
                if not obj.get("ok"):
                    raise LLMError(obj.get("description", "sendDocument failed"))


class StreamBox:
    CURSOR = "▌"

    def __init__(self, tg: TelegramAPI, chat_id: int, enabled: bool, interval: float):
        self.tg, self.chat_id = tg, chat_id
        self.enabled, self.interval = enabled, max(0.05, float(interval))
        self.message_id: int | None = None
        self.buf = ""
        self.last_edit = 0.0
        self.dirty = False
        self._typing_task: asyncio.Task | None = None
        if enabled:
            self._typing_task = asyncio.create_task(self._keep_typing())

    async def _keep_typing(self) -> None:
        while True:
            await asyncio.sleep(4.0)
            if self.message_id:
                return
            await self.tg.typing(self.chat_id)

    async def on_delta(self, chunk: str) -> None:
        if not self.enabled:
            self.buf += chunk
            return
        self.buf += chunk
        self.dirty = True
        now = time.time()
        if self.message_id is None:
            self.message_id = (
                await self.tg.call(
                    "sendMessage",
                    chat_id=self.chat_id,
                    text=(self.buf[-3500:] + self.CURSOR),
                    disable_web_page_preview=True,
                )
                or {}
            ).get("message_id")
            self.last_edit = now
            self.dirty = False
            return
        if now - self.last_edit >= self.interval and self.dirty:
            self.last_edit = now
            self.dirty = False
            await self.tg.edit(self.chat_id, self.message_id, self.buf[-3500:] + self.CURSOR)

    async def notify(self, text: str) -> None:
        if not self.enabled:
            return
        if self.message_id is None:
            self.message_id = (
                await self.tg.call(
                    "sendMessage",
                    chat_id=self.chat_id,
                    text=text + "\n" + self.CURSOR,
                    disable_web_page_preview=True,
                )
                or {}
            ).get("message_id")
        else:
            await self.tg.edit(self.chat_id, self.message_id, text + "\n" + self.buf[-3000:] + self.CURSOR)
        self.last_edit = time.time()

    async def reset(self) -> None:
        self.buf = ""
        self.dirty = False

    async def finish(self, text: str, notes: list[str] | None = None) -> None:
        if self._typing_task and not self._typing_task.done():
            self._typing_task.cancel()
        text = text or self.buf
        if self.message_id is not None:
            await self.tg.edit(self.chat_id, self.message_id, text[:TG_MAX_LEN])
            for part in split_text(text[TG_MAX_LEN:]):
                await self.tg.send(self.chat_id, part)
            return
        if text.strip():
            await self.tg.send(self.chat_id, text)

    async def fail(self, text: str) -> None:
        if self._typing_task and not self._typing_task.done():
            self._typing_task.cancel()
        if self.message_id is not None:
            await self.tg.edit(self.chat_id, self.message_id, text[:TG_MAX_LEN])
        else:
            with contextlib.suppress(Exception):
                await self.tg.send(self.chat_id, text)


HELP_TEXT = """🤖 *Bot AI & Reverse Engineering* {bot}

💬 Nhắn tin trực tiếp hoặc gửi kèm file `.ipa` / `.apk` / `.zip` / `.dylib` để mổ, quét key và patch tự động.
🖼️ Gửi ảnh để phân tích UI/lỗi. 📎 Gửi file code `.py/.x/.m/.plist/.json` để đọc trực tiếp.

*Lệnh:*
/help — bảng lệnh này
/ipa — unpack / ls / grep / scan / patch / pack / clean
/apk — decode & crack APK Android
/files — xem & chọn tệp đang lưu | /loadfile <path>
/agent <mục_tiêu> — chạy Agent tự động chuỗi tool
/theos — môi trường giả lập Theos | /run <cmd> — chạy bash
/clear — xoá bộ nhớ | /history 20 | /export
/model `deepseek-chat` — đổi model | /models — danh sách model
/persona `coder` — đổi tính cách | /system <prompt>
/temperature 0.4 | /stream off | /stats | /ping | /id

Chat id của bạn: `{me}`"""


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Bot Telegram AI (OpenAI-compatible)")
    p.add_argument("--token", help="Bot token")
    p.add_argument("--model", help="Tên model mặc định")
    p.add_argument("--base-url", help="Base URL API LLM")
    p.add_argument("--api-key", help="API key LLM")
    p.add_argument("--db", help="Đường dẫn file SQLite")
    p.add_argument("--env-file", default=".env", help="File .env")
    p.add_argument("--no-stream", action="store_true", help="Tắt streaming")
    p.add_argument("--version", action="version", version=f"tg-ai-bot {__version__}")
    return p


async def amain(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    cfg = Config.from_env(args.env_file)
    if args.token:
        cfg.bot_token = args.token
    if args.model:
        cfg.model = args.model
    if args.base_url:
        cfg.llm_base_url = args.base_url.rstrip("/")
    if args.api_key:
        cfg.llm_api_key = args.api_key
    if args.db:
        cfg.db_path = args.db
    if args.no_stream:
        cfg.stream = False

    logging.basicConfig(
        level=getattr(logging, cfg.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%H:%M:%S",
    )

    errs = cfg.validate()
    if errs:
        print("\n".join("❌ " + e for e in errs), file=sys.stderr)
        return 2

    db = Database(cfg.db_path)
    llm = LLMClient(cfg.llm_base_url, cfg.llm_api_key, cfg.request_timeout, cfg.proxy)
    tools = ToolRunner(
        enable_python=cfg.enable_python_tool,
        python_timeout=cfg.python_tool_timeout,
        proxy=cfg.proxy,
        data_dir=cfg.data_dir,
        max_upload_dir_mb=cfg.max_upload_dir_mb,
    )
    tg = TelegramAPI(cfg.bot_token, cfg.api_base, cfg.proxy)
    bot = AIBot(cfg, db, llm, tools, tg)

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, bot.stop)

    print(f"🚀 tg-ai-bot {__version__} | model={cfg.model} | base={cfg.llm_base_url} | db={cfg.db_path}")
    try:
        await bot.start()
        await bot.run_polling()
    except LLMError as e:
        print(f"❌ {e}", file=sys.stderr)
        return 1
    finally:
        print("👋 Đang tắt...")
        await bot.wait_background()
        await llm.close()
        await tools.close()
        await tg.close()
        db.close()
    return 0


def main() -> None:
    try:
        sys.exit(asyncio.run(amain()))
    except KeyboardInterrupt:
        sys.exit(0)


if __name__ == "__main__":
    main()