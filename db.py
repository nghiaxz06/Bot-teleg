"""
Tầng lưu trữ SQLite: lịch sử hội thoại, tóm tắt dài hạn, cài đặt từng chat.
Chỉ dùng stdlib (sqlite3) - không cần aiosqlite.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS messages(
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id    TEXT NOT NULL,
    role       TEXT NOT NULL,
    content    TEXT NOT NULL,
    meta       TEXT DEFAULT '{}',
    tokens     INTEGER DEFAULT 0,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_id, id);

CREATE TABLE IF NOT EXISTS conversations(
    chat_id    TEXT PRIMARY KEY,
    summary    TEXT DEFAULT '',
    updated_at REAL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings(
    chat_id     TEXT PRIMARY KEY,
    model       TEXT,
    temperature REAL,
    system      TEXT,
    persona     TEXT,
    stream      INTEGER,
    updated_at  REAL
);

CREATE TABLE IF NOT EXISTS usage(
    day        TEXT NOT NULL,
    chat_id    TEXT NOT NULL,
    requests   INTEGER DEFAULT 0,
    prompt_ch  INTEGER DEFAULT 0,
    output_ch  INTEGER DEFAULT 0,
    PRIMARY KEY(day, chat_id)
);
"""


def estimate_tokens(text: str) -> int:
    """Ước lượng token ~ 4 ký tự/token (đủ tốt cho việc cắt ngữ cảnh)."""
    if not text:
        return 0
    return max(1, len(text) // 4)


class Database:
    def __init__(self, path: str = "data/bot.db"):
        self.path = path
        d = os.path.dirname(os.path.abspath(path))
        os.makedirs(d, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    # ------------------------------------------------------------ messages
    def add_message(self, chat_id: str, role: str, content: str, meta: dict | None = None) -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO messages(chat_id, role, content, meta, tokens, created_at) VALUES(?,?,?,?,?,?)",
                (chat_id, role, content, json.dumps(meta or {}, ensure_ascii=False),
                 estimate_tokens(content), time.time()),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def recent(self, chat_id: str, limit: int = 40) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT role, content, meta, tokens, created_at FROM messages "
                "WHERE chat_id=? ORDER BY id DESC LIMIT ?",
                (chat_id, limit),
            ).fetchall()
        out = []
        for r in reversed(rows):
            item = {"role": r["role"], "content": r["content"], "tokens": r["tokens"]}
            try:
                item["meta"] = json.loads(r["meta"] or "{}")
            except json.JSONDecodeError:
                item["meta"] = {}
            out.append(item)
        return out

    def count_messages(self, chat_id: str) -> int:
        with self._lock:
            return int(self._conn.execute(
                "SELECT COUNT(*) c FROM messages WHERE chat_id=?", (chat_id,)).fetchone()["c"])

    def clear(self, chat_id: str) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM messages WHERE chat_id=?", (chat_id,))
            self._conn.execute("UPDATE conversations SET summary='' WHERE chat_id=?", (chat_id,))
            self._conn.commit()
            return cur.rowcount

    def delete_older(self, chat_id: str, keep_ids: list[int]) -> None:
        """Xoá các message không nằm trong danh sách giữ (dùng sau khi tóm tắt)."""
        if not keep_ids:
            return
        marks = ",".join("?" * len(keep_ids))
        with self._lock:
            self._conn.execute(
                f"DELETE FROM messages WHERE chat_id=? AND id NOT IN ({marks})",
                [chat_id, *keep_ids],
            )
            self._conn.commit()

    def ids_range(self, chat_id: str, limit: int) -> list[int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id FROM messages WHERE chat_id=? ORDER BY id DESC LIMIT ?",
                (chat_id, limit)).fetchall()
        return [int(r["id"]) for r in rows]

    # ------------------------------------------------------------ summary
    def get_summary(self, chat_id: str) -> str:
        with self._lock:
            row = self._conn.execute(
                "SELECT summary FROM conversations WHERE chat_id=?", (chat_id,)).fetchone()
        return (row["summary"] if row else "") or ""

    def set_summary(self, chat_id: str, summary: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO conversations(chat_id, summary, updated_at) VALUES(?,?,?) "
                "ON CONFLICT(chat_id) DO UPDATE SET summary=excluded.summary, updated_at=excluded.updated_at",
                (chat_id, summary, time.time()),
            )
            self._conn.commit()

    # ------------------------------------------------------------ settings
    def get_settings(self, chat_id: str) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM settings WHERE chat_id=?", (chat_id,)).fetchone()
        return dict(row) if row else {}

    def set_setting(self, chat_id: str, key: str, value: Any) -> None:
        allowed = {"model", "temperature", "system", "persona", "stream"}
        if key not in allowed:
            raise KeyError(key)
        with self._lock:
            self._conn.execute(
                f"INSERT INTO settings(chat_id, {key}, updated_at) VALUES(?,?,?) "
                f"ON CONFLICT(chat_id) DO UPDATE SET {key}=excluded.{key}, updated_at=excluded.updated_at",
                (chat_id, value, time.time()),
            )
            self._conn.commit()

    # ------------------------------------------------------------ usage
    def bump_usage(self, chat_id: str, prompt_chars: int, output_chars: int) -> None:
        day = time.strftime("%Y-%m-%d")
        with self._lock:
            self._conn.execute(
                "INSERT INTO usage(day, chat_id, requests, prompt_ch, output_ch) VALUES(?,?,1,?,?) "
                "ON CONFLICT(day, chat_id) DO UPDATE SET requests=requests+1, "
                "prompt_ch=prompt_ch+excluded.prompt_ch, output_ch=output_ch+excluded.output_ch",
                (day, chat_id, prompt_chars, output_chars),
            )
            self._conn.commit()

    def usage_today(self, chat_id: str) -> dict[str, int]:
        day = time.strftime("%Y-%m-%d")
        with self._lock:
            row = self._conn.execute(
                "SELECT requests, prompt_ch, output_ch FROM usage WHERE day=? AND chat_id=?",
                (day, chat_id)).fetchone()
        if not row:
            return {"requests": 0, "prompt_ch": 0, "output_ch": 0}
        return {"requests": row["requests"], "prompt_ch": row["prompt_ch"], "output_ch": row["output_ch"]}

    def close(self) -> None:
        with self._lock:
            self._conn.close()