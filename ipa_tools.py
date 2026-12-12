import logging
import os
import re
import shutil
import zipfile
from typing import List, Optional, Set, Tuple

log = logging.getLogger("ipa_tools")

# ARM64: mov w0, #1 (0x52800020) + ret (0xd65f03c0) in little-endian bytes
ARM64_RET_TRUE = list(b"\x20\x00\x80\x52\xc0\x03\x5f\xd6")

MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
}

DEFAULT_PATCH_KEYWORDS = [
    "isvip",
    "ispremium",
    "checklicense",
    "checkreceipt",
    "isvalid",
    "ispro",
    "verify",
    "auth",
]


def cleanup_upload_dir(
    upload_dir: str,
    max_bytes: int,
    keep_path: Optional[str] = None,
) -> List[str]:
    """Xóa các file cũ trong upload_dir khi tổng dung lượng vượt max_bytes."""
    removed: List[str] = []
    if not os.path.isdir(upload_dir):
        return removed

    entries: List[Tuple[float, str, int]] = []
    total_size = 0
    for name in os.listdir(upload_dir):
        fp = os.path.join(upload_dir, name)
        if not os.path.isfile(fp):
            continue
        try:
            st = os.stat(fp)
            total_size += st.st_size
            entries.append((st.st_mtime, fp, st.st_size))
        except Exception:
            continue

    if total_size <= max_bytes:
        return removed

    entries.sort(key=lambda item: (0 if item[1].lower().endswith(".ipa") else 1, item[0]))
    for _, fp, sz in entries:
        if total_size <= max_bytes:
            break
        if keep_path and os.path.abspath(fp) == os.path.abspath(keep_path):
            continue
        try:
            os.remove(fp)
            total_size -= sz
            removed.append(os.path.basename(fp))
        except Exception as e:
            log.warning("cleanup remove failed for %s: %s", fp, e)

    return removed


def extract_ipa(filepath: str) -> Tuple[Optional[str], str]:
    """Giải nén file .ipa và trả về (extract_dir, app_dir hoặc thông báo lỗi)."""
    extract_dir = filepath + "_extract"
    if os.path.exists(extract_dir):
        shutil.rmtree(extract_dir, ignore_errors=True)
    os.makedirs(extract_dir, exist_ok=True)
    try:
        with zipfile.ZipFile(filepath, "r") as zip_ref:
            zip_ref.extractall(extract_dir)
    except Exception as e:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return None, f"Lỗi giải nén: {e}"

    payload_dir = os.path.join(extract_dir, "Payload")
    if not os.path.isdir(payload_dir):
        shutil.rmtree(extract_dir, ignore_errors=True)
        return None, "Không tìm thấy thư mục Payload."

    app_dir: Optional[str] = None
    for root, dirs, _ in os.walk(payload_dir):
        for d in dirs:
            if d.endswith(".app"):
                app_dir = os.path.join(root, d)
                break
        if app_dir:
            break

    if not app_dir:
        shutil.rmtree(extract_dir, ignore_errors=True)
        return None, "Không tìm thấy Payload/AppName.app"
    return extract_dir, app_dir


def find_binary(app_dir: str) -> Optional[str]:
    """Tìm file thực thi chính hoặc Mach-O binary trong thư mục .app."""
    app_name = os.path.basename(app_dir).replace(".app", "")
    binary_path = os.path.join(app_dir, app_name)
    if os.path.exists(binary_path) and os.path.isfile(binary_path):
        return binary_path

    for f in os.listdir(app_dir):
        fp = os.path.join(app_dir, f)
        if os.path.isfile(fp):
            try:
                with open(fp, "rb") as check_f:
                    if check_f.read(4) in MACHO_MAGICS:
                        return fp
            except Exception:
                pass
    return None


def repack_ipa(extract_dir: str, out_path: str) -> bool:
    """Đóng gói lại thư mục giải nén thành file .ipa."""
    try:
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zipf:
            for root, _, files in os.walk(extract_dir):
                for file in files:
                    file_path = os.path.join(root, file)
                    zipf.write(file_path, os.path.relpath(file_path, extract_dir))
        return True
    except Exception as e:
        log.warning("repack_ipa failed: %s", e)
        return False


def patch_arm64_binary_with_lief(
    binary_path: str,
    keywords: Optional[List[str]] = None,
) -> Tuple[int, List[str]]:
    """Patch các hàm khớp từ khóa trên binary Mach-O ARM64 bằng LIEF."""
    import lief

    kw_list = keywords or DEFAULT_PATCH_KEYWORDS
    parsed = lief.parse(binary_path)
    if parsed is None:
        raise RuntimeError("Không parse được binary.")

    target = parsed
    if hasattr(parsed, "take") and hasattr(lief.MachO, "HEADER_CPU_TYPE"):
        arm64_slice = parsed.take(lief.MachO.HEADER_CPU_TYPE.ARM64)
        if arm64_slice is not None:
            target = arm64_slice

    if getattr(target, "header", None) is not None and hasattr(lief.MachO, "HEADER_CPU_TYPE"):
        cpu_type = getattr(target.header, "cpu_type", None)
        if cpu_type not in (None, lief.MachO.HEADER_CPU_TYPE.ARM64):
            raise RuntimeError(f"Kiến trúc không phải ARM64: {cpu_type}")

    patched_count = 0
    details: List[str] = []
    seen_addrs: Set[int] = set()

    for func in getattr(target, "functions", []):
        name = getattr(func, "name", "") or ""
        addr = getattr(func, "address", 0) or 0
        if not addr or addr in seen_addrs:
            continue
        if any(k in name.lower() for k in kw_list):
            try:
                target.patch_address(addr, ARM64_RET_TRUE)
                seen_addrs.add(addr)
                patched_count += 1
                details.append(f"- `{name}` @ `0x{addr:x}`")
            except Exception as err:
                details.append(f"- Lỗi patch `{name}` @ `0x{addr:x}`: {err}")

    if patched_count > 0:
        target.write(binary_path)
    return patched_count, details


def auto_patch_and_repack(
    filepath: str,
    upload_dir: str,
    max_upload_bytes: int,
    max_upload_mb: int,
    keywords: Optional[List[str]] = None,
) -> Tuple[str, str]:
    """Giải nén IPA, patch binary ARM64 bằng LIEF và đóng gói lại IPA mới."""
    extract_dir, app_dir = extract_ipa(filepath)
    if not extract_dir:
        return app_dir, ""
    try:
        binary_path = find_binary(app_dir)
        if not binary_path:
            return "Không tìm thấy file thực thi.", ""

        msg_log = f"Binary: `{os.path.basename(binary_path)}`\n\n"
        try:
            patched_count, details = patch_arm64_binary_with_lief(binary_path, keywords)
            if patched_count > 0:
                msg_log += f"Đã patch {patched_count} hàm ARM64:\n" + "\n".join(details[:25]) + "\n"
            else:
                msg_log += "Không tìm thấy hàm khớp từ khóa.\n"
        except Exception as e:
            msg_log += f"Lỗi patch: {e}\n"

        out_name = os.path.basename(filepath).replace(".ipa", "_patched.ipa")
        out_path = os.path.join(upload_dir, out_name)
        if repack_ipa(extract_dir, out_path):
            removed = cleanup_upload_dir(upload_dir, max_upload_bytes, keep_path=out_path)
            if removed:
                msg_log += f"Đã dọn {len(removed)} file cũ do vượt ngưỡng {max_upload_mb}MB.\n"
            return msg_log + f"\nĐã đóng gói: `{out_name}`", out_path
        return msg_log + "\nLỗi đóng gói IPA.", ""
    finally:
        shutil.rmtree(extract_dir, ignore_errors=True)


def deep_scan_for_keys(extract_dir: str) -> str:
    """Quét chuỗi ASCII khả nghi liên quan key/token/URL trong thư mục IPA đã giải nén."""
    results: List[str] = []
    keywords = re.compile(r"(?i)(api[_-]?key|token|secret|license|passwd|password|auth|bearer|jwt)")
    url_pattern = re.compile(r"(https?://[^\s]+)")
    try:
        for root, _, files in os.walk(extract_dir):
            for file in files:
                filepath = os.path.join(root, file)
                try:
                    if os.path.getsize(filepath) > 15 * 1024 * 1024:
                        continue
                    with open(filepath, "rb") as f:
                        content = f.read()
                    strings_found = re.findall(rb"[ -~]{5,}", content)
                    matched = False
                    for s_bytes in strings_found:
                        s = s_bytes.decode("ascii", errors="ignore")
                        if s.startswith("_$s") or s.startswith("$s") or len(s) > 100:
                            continue
                        if keywords.search(s) or (url_pattern.search(s) and len(s) < 200):
                            if not any(ign in s for ign in ["NSBundle", "CFBundle", "com.apple", "UIApplication"]):
                                matched = True
                                break
                    if matched:
                        rel_path = os.path.relpath(filepath, extract_dir)
                        results.append(f"- `{rel_path}`")
                except Exception:
                    pass
    finally:
        shutil.rmtree(extract_dir, ignore_errors=True)

    if not results:
        return "Không tìm thấy file chứa keyword key/token/URL khớp."
    return "**File có chuỗi khớp từ khóa:**\n\n" + "\n".join(results)