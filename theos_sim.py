import os
import re
import shutil
import subprocess
from typing import List, Tuple

BLOCKED_CMD_PATTERNS = [
    r"\brm\s+-rf\s+/(\s|\*|$)",
    r"\b(shutdown|reboot|poweroff|halt|mkfs|dd\s+if=)\b",
    r"\b(printenv|env)\b",
    r":\(\)\{\s*:\|\:&\s*\};:",
]

ALLOWED_SHELL_PREFIXES = (
    "ls",
    "pwd",
    "cat",
    "head",
    "tail",
    "find",
    "grep",
    "wc",
    "echo",
    "mkdir",
    "touch",
    "python3",
    "python",
    "clang",
    "clang++",
    "make",
    "theos",
)


class TheosTerminalSimulator:
    """Môi trường giả lập terminal, kiểm tra cú pháp Logos/ObjC và ghi file workspace Theos."""

    def __init__(self, base_dir: str) -> None:
        self.base_dir = os.path.join(base_dir, "theos_ws")
        os.makedirs(self.base_dir, exist_ok=True)

    def user_ws(self, user_id: int) -> str:
        ws = os.path.join(self.base_dir, f"u_{user_id}")
        os.makedirs(ws, exist_ok=True)
        return ws

    def _safe_rel_path(self, user_id: int, rel_path: str) -> Tuple[bool, str]:
        ws = os.path.abspath(self.user_ws(user_id))
        cleaned = (rel_path or "").strip().lstrip("/\\")
        if not cleaned:
            return False, "Thiếu đường dẫn file trong workspace."
        target = os.path.abspath(os.path.join(ws, cleaned))
        if target != ws and not target.startswith(ws + os.sep):
            return False, "Đường dẫn nằm ngoài workspace cho phép."
        return True, target

    def write_file(self, user_id: int, rel_path: str, content: str) -> str:
        ok, target = self._safe_rel_path(user_id, rel_path)
        if not ok:
            return target
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(content)
        rel_disp = os.path.relpath(target, self.user_ws(user_id))
        return f"Đã ghi `{rel_disp}` ({len(content)} ký tự)."

    def auto_save_code_from_message(self, user_id: int, raw_text: str) -> List[str]:
        """Tự trích block code trong tin nhắn và lưu vào file tương ứng nếu có chỉ định tên file."""
        saved: List[str] = []
        if not raw_text or "```" not in raw_text:
            return saved

        pattern = re.compile(r"```([a-zA-Z0-9_+-]*)\n(.*?)```", re.DOTALL)
        matches = list(pattern.finditer(raw_text))
        if not matches:
            return saved

        for idx, m in enumerate(matches):
            lang = (m.group(1) or "").strip().lower()
            code_body = m.group(2)
            if not code_body.strip():
                continue

            # Tìm tên file ngay trước block code hoặc dòng đầu tiên dạng // file: Tweak.x
            before = raw_text[: m.start()].splitlines()[-2:]
            before_str = " ".join(before)
            file_match = re.search(
                r"\b([\w./-]+\.(?:x|xm|m|mm|h|hpp|c|cpp|py|mk|sh|plist))\b",
                before_str,
                flags=re.IGNORECASE,
            )
            if file_match:
                rel_name = file_match.group(1).strip("./")
            else:
                first_line = code_body.strip().splitlines()[0] if code_body.strip() else ""
                hdr_match = re.search(r"(?://|#)\s*(?:file|path)\s*:\s*([\w./-]+)", first_line, flags=re.IGNORECASE)
                if hdr_match:
                    rel_name = hdr_match.group(1).strip("./")
                elif "%hook" in code_body or lang in ("objc", "obj-c", "logos"):
                    rel_name = f"DemoTweak/Tweak_{idx + 1}.x"
                elif lang == "makefile" or "THEOS" in code_body:
                    rel_name = f"DemoTweak/Makefile_{idx + 1}" if idx > 0 else "DemoTweak/Makefile"
                elif lang == "python":
                    rel_name = f"scripts/snippet_{idx + 1}.py"
                else:
                    rel_name = f"snippets/code_{idx + 1}.txt"

            res = self.write_file(user_id, rel_name, code_body.lstrip("\n"))
            if res.startswith("Đã ghi"):
                saved.append(rel_name)

        return saved

    def init_tweak_project(
        self,
        user_id: int,
        project_name: str = "DemoTweak",
        bundle_id: str = "com.example.targetapp",
        tweak_code: str = "",
    ) -> str:
        safe_name = re.sub(r"[^A-Za-z0-9_-]", "", project_name or "DemoTweak") or "DemoTweak"
        ws = self.user_ws(user_id)
        proj_dir = os.path.join(ws, safe_name)
        os.makedirs(proj_dir, exist_ok=True)

        makefile_path = os.path.join(proj_dir, "Makefile")
        if not os.path.exists(makefile_path):
            makefile_content = (
                "TARGET := iphone:clang:latest:15.0\n"
                "ARCHS = arm64\n\n"
                "include $(THEOS)/makefiles/common.mk\n\n"
                f"TWEAK_NAME = {safe_name}\n"
                f"{safe_name}_FILES = Tweak.x\n"
                f"{safe_name}_CFLAGS = -fobjc-arc\n\n"
                "include $(THEOS_MAKE_FILES)/tweak.mk\n"
            )
            with open(makefile_path, "w", encoding="utf-8") as f:
                f.write(makefile_content)

        control_path = os.path.join(proj_dir, "control")
        if not os.path.exists(control_path):
            control_content = (
                f"Package: com.nghia.{safe_name.lower()}\n"
                f"Name: {safe_name}\n"
                "Version: 0.0.1\n"
                "Architecture: iphoneos-arm64\n"
                "Description: Simulated Theos tweak project\n"
                "Maintainer: Nghia\n"
                "Author: Nghia\n"
                "Section: Tweaks\n"
            )
            with open(control_path, "w", encoding="utf-8") as f:
                f.write(control_content)

        tweak_path = os.path.join(proj_dir, "Tweak.x")
        code_to_write = tweak_code.strip() or (
            f"// Target bundle: {bundle_id}\n"
            "%hook NSObject\n"
            "- (BOOL)isPremium {\n"
            "    return YES;\n"
            "}\n"
            "%end\n"
        )
        with open(tweak_path, "w", encoding="utf-8") as f:
            f.write(code_to_write + "\n")

        return f"Đã khởi tạo project Theos giả lập tại `{safe_name}/` (`Makefile`, `control`, `Tweak.x`)."

    def _is_safe_command(self, cmd: str) -> Tuple[bool, str]:
        stripped = cmd.strip()
        if not stripped:
            return False, "Lệnh rỗng."
        for pat in BLOCKED_CMD_PATTERNS:
            if re.search(pat, stripped, flags=re.IGNORECASE):
                return False, "Lệnh bị chặn vì lý do an toàn."
        first_token = stripped.split()[0].lower()
        if first_token not in ALLOWED_SHELL_PREFIXES:
            return False, (
                f"Lệnh `{first_token}` chưa nằm trong danh sách giả lập cho phép. "
                "Dùng: `ls`, `cat`, `find`, `grep`, `python3`, `clang`, `make`, `theos`, `init <TênTweak>`, hoặc `save <file> :: <code_1_dòng>`."
            )
        return True, ""

    def check_logos_syntax(self, filepath: str) -> List[str]:
        """Kiểm tra cú pháp cơ bản cho file Logos/ObjC (.x / .xm / .m / .mm)."""
        issues: List[str] = []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
        except Exception as e:
            return [f"Không đọc được file: {e}"]

        open_hooks = len(re.findall(r"%hook\b", content))
        end_hooks = len(re.findall(r"%end\b", content))
        if open_hooks != end_hooks:
            issues.append(f"Lệch số lượng `%hook` ({open_hooks}) và `%end` ({end_hooks}).")

        # Kiểm tra cân bằng dấu ngoặc nhọn/tròn (bỏ qua chuỗi & comment đơn giản)
        code_only = re.sub(r"//.*", "", content)
        code_only = re.sub(r"/\*.*?\*/", "", code_only, flags=re.DOTALL)
        code_only = re.sub(r'"(?:\\.|[^"\\])*"', "", code_only)
        if code_only.count("{") != code_only.count("}"):
            issues.append(f"Lệch dấu ngoặc `{{` ({code_only.count('{')}) và `}}` ({code_only.count('}')}).")
        if code_only.count("(") != code_only.count(")"):
            issues.append(f"Lệch dấu ngoặc `(` ({code_only.count('(')}) và `)` ({code_only.count(')')}).")

        if "%orig" in content and open_hooks == 0:
            issues.append("Dùng `%orig` nhưng không có khối `%hook` nào.")

        if re.search(r"\b(UIView|UIViewController|NSString|NSArray|NSDictionary)\b", content) and not re.search(
            r"#import\s+<(?:UIKit|Foundation)/", content
        ):
            issues.append("Có dùng class Foundation/UIKit nhưng chưa thấy `#import <Foundation/Foundation.h>` hoặc `<UIKit/UIKit.h>`.")

        return issues

    def run_command(self, user_id: int, raw_cmd: str, timeout: int = 25) -> str:
        cmd = (raw_cmd or "").strip()
        if not cmd:
            return "Cú pháp: `/theos <lệnh | init <TênTweak> | save <file> :: <code_1_dòng> | make | reset_ws>`"

        ws = self.user_ws(user_id)

        if cmd.lower().startswith("init"):
            parts = cmd.split()
            proj = parts[1] if len(parts) > 1 else "DemoTweak"
            bundle = parts[2] if len(parts) > 2 else "com.target.app"
            return self.init_tweak_project(user_id, proj, bundle)

        if cmd.lower().startswith("save ") and "::" in cmd:
            _, rest = cmd.split(" ", 1)
            rel_f, code_txt = rest.split("::", 1)
            return self.write_file(user_id, rel_f.strip(), code_txt.strip() + "\n")

        if cmd.lower() in ("reset_ws", "clean_ws"):
            shutil.rmtree(ws, ignore_errors=True)
            os.makedirs(ws, exist_ok=True)
            return "Đã làm sạch workspace Theos giả lập."

        ok, reason = self._is_safe_command(cmd)
        if not ok:
            return reason

        first_tok = cmd.split()[0].lower()
        if first_tok == "make" and not shutil.which("make"):
            return self._simulate_make(ws)

        try:
            res = subprocess.run(
                cmd,
                cwd=ws,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            out = (res.stdout or "").strip()
            err = (res.stderr or "").strip()
            combined = "\n".join(x for x in (out, err) if x).strip()
            if not combined:
                combined = f"Hoàn tất (exit code {res.returncode})."
            if first_tok == "make":
                sim_note = self._simulate_make(ws)
                combined = f"{combined}\n\n{sim_note}"
            return combined[:3500]
        except subprocess.TimeoutExpired:
            return f"Lệnh quá thời gian chờ ({timeout}s)."
        except Exception as e:
            return f"Lỗi thực thi giả lập: {e}"

    def _simulate_make(self, ws: str) -> str:
        projects: List[str] = []
        for root, _, files in os.walk(ws):
            if "Makefile" in files:
                projects.append(root)
        if not projects:
            return "[THEOS-SIM] Không thấy `Makefile`. Chạy `/theos init DemoTweak` để tạo project mẫu."

        logs: List[str] = ["[THEOS-SIM] Đang kiểm tra cấu trúc & cú pháp Logos/ObjC..."]
        for pdir in projects:
            rel = os.path.relpath(pdir, ws)
            tweak_file = os.path.join(pdir, "Tweak.x")
            control_file = os.path.join(pdir, "control")
            has_control = os.path.exists(control_file)
            has_tweak = os.path.exists(tweak_file)
            logs.append(
                f"- Project `{rel}`: Makefile=OK, control={'OK' if has_control else 'MISSING'}, "
                f"Tweak.x={'OK' if has_tweak else 'MISSING'}"
            )
            if has_tweak:
                issues = self.check_logos_syntax(tweak_file)
                if issues:
                    for iss in issues:
                        logs.append(f"  [WARN] {rel}/Tweak.x: {iss}")
                else:
                    logs.append(f"  [OK] {rel}/Tweak.x đạt kiểm tra cú pháp cơ bản.")
        return "\n".join(logs)

    def summarize_workspace(self, user_id: int) -> str:
        ws = self.user_ws(user_id)
        entries: List[str] = []
        for root, _, files in os.walk(ws):
            for fn in sorted(files):
                rel = os.path.relpath(os.path.join(root, fn), ws)
                entries.append(rel)
                if len(entries) >= 20:
                    break
            if len(entries) >= 20:
                break
        if not entries:
            return ""
        return "[THEOS WORKSPACE FILES]: " + ", ".join(entries) 