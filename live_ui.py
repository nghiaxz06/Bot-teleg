import asyncio
import time
from typing import Any, List, Optional

from telegram import InlineKeyboardButton, InlineKeyboardMarkup


class LiveStatusCard:
    """Giao diện trạng thái cập nhật liên tục bằng edit_message_text + nút Dừng."""

    def __init__(
        self,
        msg_obj: Any,
        title: str,
        total_steps: int = 8,
        min_edit_interval: float = 2.2,
    ) -> None:
        self.msg = msg_obj
        self.title = title
        self.total_steps = max(1, total_steps)
        self.min_edit_interval = min_edit_interval
        self.start_ts = time.monotonic()
        self.last_edit_ts = 0.0
        self.step = 0
        self.state_label = "Đang khởi tạo"
        self.detail = ""
        self.logs: List[str] = []
        self.cancelled = False
        self._lock = asyncio.Lock()

    def stop_keyboard(self) -> InlineKeyboardMarkup:
        return InlineKeyboardMarkup(
            [[InlineKeyboardButton("⏹ Dừng tác vụ", callback_data="live_stop")]]
        )

    def request_stop(self) -> None:
        self.cancelled = True
        self.state_label = "Đang dừng theo yêu cầu"

    def append_log(self, line: str, max_lines: int = 6) -> None:
        clean = (line or "").strip().replace("`", "")
        if not clean:
            return
        self.logs.append(clean[:110])
        if len(self.logs) > max_lines:
            self.logs = self.logs[-max_lines:]

    def render(self, done: bool = False, error: Optional[str] = None) -> str:
        elapsed = max(0.0, time.monotonic() - self.start_ts)
        if error:
            header_icon = "❌"
            status_txt = f"Lỗi: {error[:160]}"
        elif done:
            header_icon = "✅"
            status_txt = "Hoàn tất"
        elif self.cancelled:
            header_icon = "🛑"
            status_txt = "Đã dừng"
        else:
            header_icon = "⏳"
            status_txt = self.state_label

        log_block = "\n".join(f"• {item}" for item in self.logs) if self.logs else "• Chưa có log chi tiết"
        detail_line = f"\n_{self.detail[:140]}_" if self.detail and not done and not error else ""

        return (
            f"{header_icon} **{self.title}**\n"
            f"🕒 Thời gian: `{elapsed:.1f}s`  |  📌 Bước: `{self.step}/{self.total_steps}`  |  Trạng thái: `{status_txt}`"
            f"{detail_line}\n\n"
            f"```text\n{log_block}\n```"
        )[:4000]

    async def update(
        self,
        *,
        step: Optional[int] = None,
        state: Optional[str] = None,
        detail: Optional[str] = None,
        log_line: Optional[str] = None,
        force: bool = False,
        done: bool = False,
        error: Optional[str] = None,
    ) -> None:
        async with self._lock:
            if step is not None:
                self.step = step
            if state is not None:
                self.state_label = state
            if detail is not None:
                self.detail = detail
            if log_line:
                self.append_log(log_line)

            now = time.monotonic()
            should_edit = force or done or bool(error) or (now - self.last_edit_ts >= self.min_edit_interval)
            if not should_edit:
                return

            self.last_edit_ts = now
            rendered = self.render(done=done, error=error)
            markup = None if (done or error or self.cancelled) else self.stop_keyboard()
            try:
                await self.msg.edit_text(rendered, parse_mode="Markdown", reply_markup=markup)
            except Exception:
                try:
                    await self.msg.edit_text(rendered, reply_markup=markup)
                except Exception:
                    pass 