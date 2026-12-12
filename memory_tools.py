import json
import logging
import os
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("memory_tools")


class BotMemoryStore:
    """Quản lý lịch sử chat ngắn hạn + trí nhớ dài hạn theo user và theo app/IPA."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path, timeout=10)

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS chat_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    timestamp REAL NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS user_memories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    category TEXT NOT NULL DEFAULT 'general',
                    content TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS app_memories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    app_key TEXT NOT NULL,
                    note TEXT NOT NULL,
                    updated_at REAL NOT NULL
                )
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_hist_user ON chat_history(user_id, id)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_mem_user ON user_memories(user_id, id)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_app_user ON app_memories(user_id, app_key, id)")
            conn.commit()
        finally:
            conn.close()

    # --- Short-term chat history ---

    def save_message(self, user_id: int, role: str, content: str) -> None:
        if not content:
            return
        try:
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT INTO chat_history (user_id, role, content, timestamp) VALUES (?, ?, ?, ?)",
                    (user_id, role, content, time.time()),
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as e:
            log.warning("save_message error: %s", e)

    def get_history(self, user_id: int, limit: int = 10) -> List[Dict[str, str]]:
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    """
                    SELECT role, content FROM (
                        SELECT role, content, id FROM chat_history
                        WHERE user_id = ? ORDER BY id DESC LIMIT ?
                    ) ORDER BY id ASC
                    """,
                    (user_id, limit),
                )
                return [{"role": r[0], "content": r[1]} for r in cur.fetchall()]
            finally:
                conn.close()
        except Exception as e:
            log.warning("get_history error: %s", e)
            return []

    def clear_history(self, user_id: int) -> None:
        try:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM chat_history WHERE user_id = ?", (user_id,))
                conn.commit()
            finally:
                conn.close()
        except Exception as e:
            log.warning("clear_history error: %s", e)

    # --- Long-term user memories ---

    def add_memory(self, user_id: int, content: str, category: str = "general") -> Tuple[bool, int]:
        cleaned = re.sub(r"\s+", " ", (content or "")).strip()
        if not cleaned:
            return False, 0
        cleaned = cleaned[:600]
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT id FROM user_memories WHERE user_id = ? AND lower(content) = lower(?)",
                    (user_id, cleaned),
                )
                existing = cur.fetchone()
                now = time.time()
                if existing:
                    mem_id = int(existing[0])
                    cur.execute(
                        "UPDATE user_memories SET category = ?, updated_at = ? WHERE id = ?",
                        (category, now, mem_id),
                    )
                    conn.commit()
                    return True, mem_id
                cur.execute(
                    "INSERT INTO user_memories (user_id, category, content, updated_at) VALUES (?, ?, ?, ?)",
                    (user_id, category, cleaned, now),
                )
                conn.commit()
                return True, int(cur.lastrowid or 0)
            finally:
                conn.close()
        except Exception as e:
            log.warning("add_memory error: %s", e)
            return False, 0

    def list_memories(self, user_id: int, limit: int = 30) -> List[Dict[str, Any]]:
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT id, category, content, updated_at FROM user_memories WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                    (user_id, limit),
                )
                return [
                    {"id": r[0], "category": r[1], "content": r[2], "updated_at": r[3]}
                    for r in cur.fetchall()
                ]
            finally:
                conn.close()
        except Exception as e:
            log.warning("list_memories error: %s", e)
            return []

    def forget_memory(self, user_id: int, target: str) -> int:
        t = (target or "").strip()
        if not t:
            return 0
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                if t.isdigit():
                    cur.execute("DELETE FROM user_memories WHERE user_id = ? AND id = ?", (user_id, int(t)))
                else:
                    cur.execute(
                        "DELETE FROM user_memories WHERE user_id = ? AND lower(content) LIKE lower(?)",
                        (user_id, f"%{t}%"),
                    )
                conn.commit()
                return cur.rowcount or 0
            finally:
                conn.close()
        except Exception as e:
            log.warning("forget_memory error: %s", e)
            return 0

    def clear_memories(self, user_id: int) -> int:
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute("DELETE FROM user_memories WHERE user_id = ?", (user_id,))
                conn.commit()
                return cur.rowcount or 0
            finally:
                conn.close()
        except Exception as e:
            log.warning("clear_memories error: %s", e)
            return 0

    # --- Per-app / per-IPA notes ---

    def add_app_note(self, user_id: int, app_key: str, note: str) -> None:
        key = (app_key or "").strip()
        val = re.sub(r"\s+", " ", (note or "")).strip()[:600]
        if not key or not val:
            return
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT id FROM app_memories WHERE user_id = ? AND app_key = ? AND lower(note) = lower(?)",
                    (user_id, key, val),
                )
                row = cur.fetchone()
                now = time.time()
                if row:
                    cur.execute("UPDATE app_memories SET updated_at = ? WHERE id = ?", (now, row[0]))
                else:
                    cur.execute(
                        "INSERT INTO app_memories (user_id, app_key, note, updated_at) VALUES (?, ?, ?, ?)",
                        (user_id, key, val, now),
                    )
                conn.commit()
            finally:
                conn.close()
        except Exception as e:
            log.warning("add_app_note error: %s", e)

    def get_app_notes(self, user_id: int, app_key: str, limit: int = 8) -> List[str]:
        if not app_key:
            return []
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT note FROM app_memories WHERE user_id = ? AND app_key = ? ORDER BY id DESC LIMIT ?",
                    (user_id, app_key, limit),
                )
                return [r[0] for r in reversed(cur.fetchall())]
            finally:
                conn.close()
        except Exception as e:
            log.warning("get_app_notes error: %s", e)
            return []

    # --- Prompt context builder ---

    def build_memory_context(self, user_id: int, app_key: Optional[str] = None, max_items: int = 15) -> str:
        mems = self.list_memories(user_id, limit=max_items)
        app_notes = self.get_app_notes(user_id, app_key, limit=6) if app_key else []
        if not mems and not app_notes:
            return ""

        lines = ["[TRÍ NHỚ RIÊNG CỦA USER]"]
        for m in reversed(mems):
            lines.append(f"- (#{m['id']} [{m['category']}]) {m['content']}")
        if app_notes:
            lines.append(f"[GHI CHÚ CHO APP: {app_key}]")
            for n in app_notes:
                lines.append(f"- {n}")
        return "\n".join(lines)


def extract_explicit_memory_phrases(text: str) -> List[str]:
    """Tự bắt các câu dạng 'nhớ rằng ...', 'ghi nhớ ...', 'lưu lại ...'."""
    if not text:
        return []
    patterns = [
        r"(?:hãy\s+)?(?:nhớ|ghi nhớ|lưu\s+(?:lại|ý)?|remember)\s+(?:rằng|là|cho\s+(?:anh|mình|t|em)\s*:?)?\s*(.+)",
    ]
    extracted: List[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        for pat in patterns:
            m = re.match(pat, s, flags=re.IGNORECASE)
            if m:
                item = m.group(1).strip(" .")
                if len(item) >= 3:
                    extracted.append(item)
                break
    return extracted