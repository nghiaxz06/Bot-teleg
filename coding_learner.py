import logging
import os
import re
import sqlite3
import time
from typing import Any, Dict, List, Optional

log = logging.getLogger("coding_learner")

LANG_PATTERNS = {
    "python": r"\b(?:def |async def |import |from .+ import |pytest|asyncio|sqlite3|lief)\b",
    "cpp": r"\b(?:#include\s*<|std::|nullptr|template\s*<|cl\s+/EHsc)\b",
    "javascript_ts": r"\b(?:const |let |var |=>|async function|interface |useEffect|npm )\b",
    "swift_objc": r"\b(?:import Foundation|import UIKit|@objc|func |class .+: UIViewController|dylib)\b",
    "bash_docker": r"\b(?:docker |git |pip |chmod |systemctl |railway |ffmpeg |grep )\b",
}

FILE_RE = re.compile(
    r"\b[\w./-]+\.(?:py|js|ts|tsx|jsx|c|cpp|h|hpp|swift|m|mm|go|rs|json|yml|yaml|toml|sh|dockerfile)\b",
    re.IGNORECASE,
)
ERROR_RE = re.compile(
    r"\b(?:ImportError|ModuleNotFoundError|SyntaxError|IndentationError|TypeError|AttributeError|"
    r"RuntimeError|KeyError|ValueError|OperationalError|TimeoutError|Exception|Traceback)\b"
)
PREF_RE = re.compile(
    r"(?:ưu tiên|thích|dùng|luôn|đừng|tránh|quy ước|style)\s+([^\n.!?]{4,140})",
    re.IGNORECASE,
)


class CodingLearner:
    """Tự học ngữ cảnh code, thói quen, lỗi gặp phải và trả lời dự phòng từ bộ nhớ cục bộ."""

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
                CREATE TABLE IF NOT EXISTS coding_knowledge (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    kind TEXT NOT NULL,
                    topic TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    weight REAL NOT NULL DEFAULT 1.0,
                    hits INTEGER NOT NULL DEFAULT 1,
                    updated_at REAL NOT NULL
                )
                """
            )
            cur.execute("CREATE INDEX IF NOT EXISTS idx_ck_user_kind ON coding_knowledge(user_id, kind, weight DESC)")
            conn.commit()
        finally:
            conn.close()

    def upsert_knowledge(self, user_id: int, kind: str, topic: str, detail: str, delta_weight: float = 0.5) -> None:
        t = re.sub(r"\s+", " ", (topic or "")).strip()[:80]
        d = re.sub(r"\s+", " ", (detail or "")).strip()[:400]
        if not t or not d:
            return
        now = time.time()
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT id, weight, hits FROM coding_knowledge WHERE user_id = ? AND kind = ? AND lower(topic) = lower(?)",
                    (user_id, kind, t),
                )
                row = cur.fetchone()
                if row:
                    kid, w, hits = int(row[0]), float(row[1]), int(row[2])
                    new_w = min(20.0, w + delta_weight)
                    cur.execute(
                        "UPDATE coding_knowledge SET detail = ?, weight = ?, hits = ?, updated_at = ? WHERE id = ?",
                        (d, new_w, hits + 1, now, kid),
                    )
                else:
                    cur.execute(
                        "INSERT INTO coding_knowledge (user_id, kind, topic, detail, weight, hits, updated_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                        (user_id, kind, t, d, max(1.0, delta_weight), now),
                    )
                conn.commit()
            finally:
                conn.close()
        except Exception as e:
            log.warning("upsert_knowledge error: %s", e)

    @staticmethod
    def _looks_like_coding(text: str) -> bool:
        if not text:
            return False
        if "```" in text or FILE_RE.search(text) or ERROR_RE.search(text):
            return True
        code_tokens = ("def ", "class ", "import ", "async ", "await ", "return ", "std::", "#include", "git ", "docker ")
        return sum(1 for tok in code_tokens if tok in text) >= 2

    def learn_from_turn(self, user_id: int, user_text: str, assistant_reply: str = "") -> List[str]:
        """Trích rút tín hiệu code từ lượt hội thoại và trả về danh sách điểm đã học."""
        learned: List[str] = []
        if not user_text or not self._looks_like_coding(user_text):
            return learned

        for lang, pat in LANG_PATTERNS.items():
            if re.search(pat, user_text):
                self.upsert_knowledge(user_id, "stack", lang, f"Đang làm việc với {lang} trong các tác vụ gần đây.", 0.4)
                learned.append(f"stack:{lang}")

        files = FILE_RE.findall(user_text)
        for fn in files[:6]:
            clean_fn = fn.strip("./")
            self.upsert_knowledge(user_id, "file", clean_fn, f"File thường xuất hiện khi code/debug: {clean_fn}", 0.6)
            learned.append(f"file:{clean_fn}")

        errors = ERROR_RE.findall(user_text)
        for err in errors[:5]:
            snippet = user_text.strip().splitlines()[-1][:180] if user_text.strip() else err
            self.upsert_knowledge(user_id, "pitfall", err, f"Từng gặp {err} — ngữ cảnh: {snippet}", 0.8)
            learned.append(f"pitfall:{err}")

        for m in PREF_RE.finditer(user_text):
            pref = m.group(1).strip(" .")
            if len(pref) >= 4:
                key = pref[:40]
                self.upsert_knowledge(user_id, "preference", key, f"Quy ước/ưu tiên của user: {pref}", 0.9)
                learned.append(f"pref:{key}")

        if assistant_reply and len(assistant_reply) > 40:
            first_line = next((ln.strip("-*# ") for ln in assistant_reply.splitlines() if ln.strip()), "")[:180]
            if first_line:
                topic = files[0].strip("./") if files else "recent_task"
                self.upsert_knowledge(user_id, "last_solution", topic, first_line, 0.3)

        return learned

    def get_top_knowledge(self, user_id: int, limit_per_kind: int = 5) -> Dict[str, List[Dict[str, Any]]]:
        result: Dict[str, List[Dict[str, Any]]] = {}
        kinds = ("preference", "file", "pitfall", "stack", "last_solution")
        try:
            conn = self._connect()
            try:
                cur = conn.cursor()
                for k in kinds:
                    cur.execute(
                        """
                        SELECT id, topic, detail, weight, hits FROM coding_knowledge
                        WHERE user_id = ? AND kind = ?
                        ORDER BY weight DESC, updated_at DESC LIMIT ?
                        """,
                        (user_id, k, limit_per_kind),
                    )
                    rows = cur.fetchall()
                    if rows:
                        result[k] = [
                            {"id": r[0], "topic": r[1], "detail": r[2], "weight": r[3], "hits": r[4]}
                            for r in rows
                        ]
            finally:
                conn.close()
        except Exception as e:
            log.warning("get_top_knowledge error: %s", e)
        return result

    def build_coding_prompt_context(self, user_id: int) -> str:
        grouped = self.get_top_knowledge(user_id, limit_per_kind=4)
        if not grouped:
            return ""
        lines = ["[TỰ HỌC NGỮ CẢNH CODE & GỢI Ý]"]
        if "preference" in grouped:
            lines.append("- Quy ước/ưu tiên: " + "; ".join(x["detail"] for x in grouped["preference"]))
        if "file" in grouped:
            lines.append("- File hay làm việc: " + ", ".join(f"`{x['topic']}`" for x in grouped["file"]))
        if "pitfall" in grouped:
            lines.append("- Lỗi từng gặp (cần cảnh báo sớm): " + "; ".join(x["detail"] for x in grouped["pitfall"]))
        if "stack" in grouped:
            lines.append("- Stack đang dùng: " + ", ".join(x["topic"] for x in grouped["stack"]))
        lines.append(
            "- Khi hỗ trợ code, hãy chủ động đưa thêm mục **Gợi ý tiếp theo** (cách tối ưu, điểm dễ lỗi/crash, hoặc bước test nhanh) phù hợp bối cảnh trên."
        )
        return "\n".join(lines)

    def build_offline_brain_reply(
        self,
        user_id: int,
        user_query: str,
        user_memories: Optional[List[Dict[str, Any]]] = None,
        app_notes: Optional[List[str]] = None,
        recent_history: Optional[List[Dict[str, str]]] = None,
        ipa_context: str = "",
    ) -> str:
        """Trả lời dựa trên trí nhớ & kiến thức code đã học khi mọi key AI đều hết token/lỗi."""
        q = (user_query or "").strip()
        q_lower = q.lower()
        tokens = {w for w in re.findall(r"[a-zA-Z0-9_./-]{3,}", q_lower)}

        grouped = self.get_top_knowledge(user_id, limit_per_kind=6)
        mems = user_memories or []
        notes = app_notes or []
        hist = recent_history or []

        def _score(txt: str) -> int:
            t_low = (txt or "").lower()
            return sum(1 for tok in tokens if tok in t_low)

        lines: List[str] = [
            "**Chế độ dự phòng (Bộ não riêng / Offline)** — *Tất cả key AI đang hết token hoặc gặp lỗi, bot trả lời từ dữ liệu đã lưu:*",
            "",
            f"**Câu hỏi / yêu cầu:** {q[:300] or '(không có text)'}",
        ]

        matched_mems = sorted(mems, key=lambda m: _score(m.get("content", "")), reverse=True)
        top_mems = [m for m in matched_mems if _score(m.get("content", "")) > 0][:4] or mems[:3]
        if top_mems:
            lines.append("\n**Trí nhớ riêng liên quan:**")
            for m in top_mems:
                lines.append(f"- `#{m['id']}` [{m['category']}]: {m['content']}")

        if notes:
            lines.append("\n**Ghi chú cho file/app đang giữ:**")
            for n in notes[:4]:
                lines.append(f"- {n}")

        learned_hits: List[str] = []
        for kind in ("preference", "file", "pitfall", "stack", "last_solution"):
            for item in grouped.get(kind, []):
                blob = f"{item['topic']} {item['detail']}"
                if _score(blob) > 0 or kind in ("preference", "pitfall"):
                    learned_hits.append(f"- [{kind}] `{item['topic']}`: {item['detail']}")
        if learned_hits:
            lines.append("\n**Kiến thức code đã tự học:**")
            lines.extend(learned_hits[:6])

        if ipa_context:
            ipa_first_lines = [ln.strip() for ln in ipa_context.splitlines() if ln.strip()][:5]
            if ipa_first_lines:
                lines.append("\n**Tóm tắt file IPA đang mở:**")
                for ln in ipa_first_lines:
                    lines.append(f"- {ln}")

        user_msgs = [h["content"] for h in hist if h.get("role") == "user" and h.get("content") != q][-2:]
        if user_msgs:
            lines.append("\n**Mạch trao đổi gần đây:**")
            for um in user_msgs:
                lines.append(f"- {um[:180]}")

        suggestions: List[str] = []
        if any(k in q_lower for k in ("importerror", "modulenotfounderror", "import", "crashed", "crash")):
            suggestions.append("Kiểm tra tên hàm/class được import có tồn tại đúng trong file module cùng thư mục và xem dòng traceback đầu tiên.")
        if any(k in q_lower for k in ("appgroup", "dylib", "ipa", "menu", "patch", "entitlement")):
            suggestions.append("Đối chiếu `Info.plist`, danh sách `.dylib` inject, đường dẫn `@rpath`/`@executable_path` và quyền `AppGroup` trước khi đóng gói lại `.ipa`.")
        if any(k in q_lower for k in ("key", "token", "quota", "429", "402", "hỏng")):
            suggestions.append("Dùng `/clear_dead` nếu chỉ bị cooldown tạm thời, hoặc cập nhật lại key AI / `CLOUDFLARE_KEY` trên môi trường deploy.")
        if not suggestions:
            suggestions.append("Ghi rõ tên file, hàm hoặc lỗi cụ thể để bot lưu thêm vào bộ nhớ cho lần tra cứu sau.")

        lines.append("\n**Gợi ý bước tiếp theo:**")
        for s in suggestions:
            lines.append(f"- {s}")

        return "\n".join(lines) 