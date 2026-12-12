import logging
import os
import plistlib
import re
import shutil
import zipfile
from typing import Any, Dict, List, Optional, Set, Tuple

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


def get_ipa_workspace_dir(filepath: str) -> str:
    return filepath + "_work"


def unpack_ipa_workspace(filepath: str) -> Tuple[bool, str]:
    """Mổ (giải nén) IPA/ZIP vào thư mục workspace giữ lại để chỉnh sửa nhiều bước."""
    if not os.path.exists(filepath):
        return False, "Không tìm thấy file trên server."
    ws_dir = get_ipa_workspace_dir(filepath)
    if os.path.exists(ws_dir):
        shutil.rmtree(ws_dir, ignore_errors=True)
    os.makedirs(ws_dir, exist_ok=True)
    try:
        with zipfile.ZipFile(filepath, "r") as zf:
            zf.extractall(ws_dir)
    except Exception as e:
        shutil.rmtree(ws_dir, ignore_errors=True)
        return False, f"Lỗi giải nén file: {e}"

    total_files = sum(len(fs) for _, _, fs in os.walk(ws_dir))
    return True, f"Đã mổ file `{os.path.basename(filepath)}` vào workspace (`{total_files}` file)."


def list_workspace_files(filepath: str, filter_ext: str = "", limit: int = 40) -> str:
    """Liệt kê file bên trong workspace đã mổ."""
    ws_dir = get_ipa_workspace_dir(filepath)
    if not os.path.isdir(ws_dir):
        ok, info = unpack_ipa_workspace(filepath)
        if not ok:
            return info

    ext = filter_ext.lower().strip()
    if ext and not ext.startswith("."):
        ext = "." + ext

    matched: List[str] = []
    for root, _, files in os.walk(ws_dir):
        for fn in sorted(files):
            rel = os.path.relpath(os.path.join(root, fn), ws_dir)
            if not ext or rel.lower().endswith(ext):
                matched.append(rel)

    if not matched:
        return f"Không có file nào khớp `{ext}` trong workspace."

    head = matched[:limit]
    extra = f"\n... và `{len(matched) - limit}` file khác." if len(matched) > limit else ""
    return f"**File trong workspace ({len(matched)}):**\n" + "\n".join(f"- `{p}`" for p in head) + extra


def search_in_workspace(filepath: str, keyword: str, max_hits: int = 20) -> str:
    """Tìm chuỗi ASCII trong các file của workspace."""
    ws_dir = get_ipa_workspace_dir(filepath)
    if not os.path.isdir(ws_dir):
        ok, info = unpack_ipa_workspace(filepath)
        if not ok:
            return info

    kw = keyword.strip()
    if not kw:
        return "Thiếu từ khóa tìm kiếm."

    pat = re.compile(re.escape(kw), re.IGNORECASE)
    hits: List[str] = []
    for root, _, files in os.walk(ws_dir):
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            try:
                if os.path.getsize(fp) > 25 * 1024 * 1024:
                    continue
                with open(fp, "rb") as fh:
                    blob = fh.read()
                for raw in re.findall(rb"[ -~]{4,200}", blob):
                    s = raw.decode("ascii", errors="ignore")
                    if pat.search(s):
                        rel = os.path.relpath(fp, ws_dir)
                        hits.append(f"- `{rel}`: `{s[:120]}`")
                        if len(hits) >= max_hits:
                            return f"**Kết quả tìm `{kw}` (tối đa {max_hits}):**\n" + "\n".join(hits)
            except Exception:
                continue

    if not hits:
        return f"Không thấy chuỗi khớp `{kw}`."
    return f"**Kết quả tìm `{kw}` ({len(hits)}):**\n" + "\n".join(hits)


def patch_workspace_hex_or_file(
    filepath: str,
    rel_target: str,
    old_hex: str,
    new_hex: str,
) -> str:
    """Patch byte hex trực tiếp trên file nằm trong workspace (VD: sửa offset/branch)."""
    ws_dir = get_ipa_workspace_dir(filepath)
    if not os.path.isdir(ws_dir):
        ok, info = unpack_ipa_workspace(filepath)
        if not ok:
            return info

    clean_rel = rel_target.lstrip("/\\")
    target_path = os.path.abspath(os.path.join(ws_dir, clean_rel))
    if not target_path.startswith(os.path.abspath(ws_dir) + os.sep) or not os.path.isfile(target_path):
        return f"Không tìm thấy file `{clean_rel}` trong workspace."

    try:
        old_bytes = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", old_hex))
        new_bytes = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", new_hex))
    except Exception as e:
        return f"Hex không hợp lệ: {e}"

    if not old_bytes or len(old_bytes) != len(new_bytes):
        return "Chuỗi hex cũ và mới phải có cùng độ dài byte (patch ghi đè trực tiếp)."

    with open(target_path, "rb") as fh:
        data = fh.read()

    count = data.count(old_bytes)
    if count == 0:
        return f"Không tìm thấy mẫu hex `{old_bytes.hex()}` trong `{clean_rel}`."

    patched = data.replace(old_bytes, new_bytes)
    with open(target_path, "wb") as fh:
        fh.write(patched)

    return f"Đã patch `{count}` vị trí trong `{clean_rel}`: `{old_bytes.hex()}` -> `{new_bytes.hex()}`."


def pack_workspace_to_ipa(
    filepath: str,
    upload_dir: str,
    max_upload_bytes: int,
) -> Tuple[bool, str, str]:
    """Đóng gói thư mục workspace thành file .ipa mới để xuất ra."""
    ws_dir = get_ipa_workspace_dir(filepath)
    if not os.path.isdir(ws_dir):
        return False, "Chưa có workspace nào được mổ. Hãy chạy `/ipa unpack` trước.", ""

    base_no_ext = os.path.splitext(os.path.basename(filepath))[0]
    out_name = f"{base_no_ext}_mod.ipa"
    out_path = os.path.join(upload_dir, out_name)
    if repack_ipa(ws_dir, out_path):
        cleanup_upload_dir(upload_dir, max_upload_bytes, keep_path=out_path)
        return True, f"Đã đóng gói lại thành `{out_name}`.", out_path
    return False, "Lỗi đóng gói lại `.ipa`.", ""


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


def _extract_ascii_hints(data: bytes, pattern: re.Pattern, limit: int = 20) -> List[str]:
    found: List[str] = []
    seen: Set[str] = set()
    for raw in re.findall(rb"[ -~]{4,180}", data):
        s = raw.decode("ascii", errors="ignore").strip()
        if pattern.search(s) and s not in seen:
            seen.add(s)
            found.append(s)
            if len(found) >= limit:
                break
    return found


def inspect_app_entitlements_and_plist(app_dir: str) -> Dict[str, Any]:
    """Đọc Info.plist và quét dấu hiệu AppGroup / auth / key trong .app."""
    info: Dict[str, Any] = {
        "bundle_id": None,
        "bundle_name": None,
        "executable": None,
        "min_os": None,
        "app_groups": [],
        "key_or_auth_hints": [],
    }
    info_plist = os.path.join(app_dir, "Info.plist")
    if os.path.isfile(info_plist):
        try:
            with open(info_plist, "rb") as fh:
                pl = plistlib.load(fh)
            if isinstance(pl, dict):
                info["bundle_id"] = pl.get("CFBundleIdentifier")
                info["bundle_name"] = pl.get("CFBundleDisplayName") or pl.get("CFBundleName")
                info["executable"] = pl.get("CFBundleExecutable")
                info["min_os"] = pl.get("MinimumOSVersion")
        except Exception as e:
            info["plist_error"] = str(e)

    group_pat = re.compile(r"(group\.[A-Za-z0-9._-]+|com\.apple\.security\.application-groups)")
    auth_pat = re.compile(r"(?i)(ipakey|license|serial|token|auth|verify|entitlement|appgroup)")

    groups: Set[str] = set()
    hints: Set[str] = set()

    for root, _, files in os.walk(app_dir):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                if os.path.getsize(fp) > 20 * 1024 * 1024:
                    continue
                with open(fp, "rb") as fh:
                    blob = fh.read()
                for g in _extract_ascii_hints(blob, group_pat, limit=15):
                    groups.add(g)
                for h in _extract_ascii_hints(blob, auth_pat, limit=15):
                    if not h.startswith("_$s") and not h.startswith("$s"):
                        hints.add(h)
            except Exception:
                continue

    info["app_groups"] = sorted(groups)[:15]
    info["key_or_auth_hints"] = sorted(hints)[:20]
    return info


def inspect_macho_dependencies(binary_path: str) -> Dict[str, Any]:
    """Kiểm tra kiến trúc và danh sách dylib liên kết của binary bằng LIEF."""
    import lief

    summary: Dict[str, Any] = {
        "binary": os.path.basename(binary_path),
        "archs": [],
        "libraries": [],
        "suspicious_libs": [],
        "error": None,
    }
    try:
        parsed = lief.parse(binary_path)
        if parsed is None:
            summary["error"] = "Không parse được Mach-O."
            return summary

        slices = list(parsed) if hasattr(parsed, "__iter__") and not hasattr(parsed, "libraries") else [parsed]
        libs: Set[str] = set()
        archs: List[str] = []

        for sl in slices:
            hdr = getattr(sl, "header", None)
            if hdr is not None and getattr(hdr, "cpu_type", None) is not None:
                archs.append(str(hdr.cpu_type).split(".")[-1])
            for lib in getattr(sl, "libraries", []) or []:
                name = getattr(lib, "name", None) or str(lib)
                if name:
                    libs.add(name)

        summary["archs"] = archs
        summary["libraries"] = sorted(libs)
        summary["suspicious_libs"] = [
            l for l in sorted(libs)
            if not l.startswith("/System/Library/") and not l.startswith("/usr/lib/")
        ]
    except Exception as e:
        summary["error"] = str(e)
    return summary


def inspect_ipa_structure(filepath: str) -> str:
    """Soi toàn cảnh tệp, plist, AppGroup và dylib trong .ipa."""
    extract_dir, app_dir = extract_ipa(filepath)
    if not extract_dir:
        return app_dir

    try:
        all_files: List[str] = []
        dylibs: List[str] = []
        for root, _, files in os.walk(extract_dir):
            for fn in files:
                fp = os.path.join(root, fn)
                rel = os.path.relpath(fp, extract_dir)
                all_files.append(rel)
                if fn.endswith(".dylib"):
                    dylibs.append(rel)

        meta = inspect_app_entitlements_and_plist(app_dir)
        binary_path = find_binary(app_dir)
        macho = inspect_macho_dependencies(binary_path) if binary_path else {"error": "Không tìm thấy binary."}

        lines = [
            f"**Báo cáo soi tệp:** `{os.path.basename(filepath)}`",
            f"- Tổng số file: `{len(all_files)}` | Dylib: `{len(dylibs)}`",
            f"- App: `{meta.get('bundle_name') or 'N/A'}` | Bundle ID: `{meta.get('bundle_id') or 'N/A'}` | Exec: `{meta.get('executable') or 'N/A'}`",
        ]

        if macho.get("error"):
            lines.append(f"- Binary: lỗi `{macho['error']}`")
        else:
            lines.append(f"- Binary `{macho['binary']}` | Archs: `{', '.join(macho['archs']) or 'N/A'}`")
            if macho.get("suspicious_libs"):
                lines.append("- Dylib ngoài hệ thống / inject: " + ", ".join(f"`{x}`" for x in macho["suspicious_libs"][:12]))

        if meta.get("app_groups"):
            lines.append("- Dấu hiệu AppGroup: " + ", ".join(f"`{g}`" for g in meta["app_groups"][:8]))
        else:
            lines.append("- Dấu hiệu AppGroup: không thấy chuỗi `group.*` rõ ràng.")

        if dylibs:
            lines.append("- Danh sách `.dylib` trong gói: " + ", ".join(f"`{d}`" for d in dylibs[:12]))

        if meta.get("key_or_auth_hints"):
            lines.append("- Gợi ý chuỗi auth/key/license: " + ", ".join(f"`{h}`" for h in meta["key_or_auth_hints"][:12]))

        return "\n".join(lines)
    finally:
        shutil.rmtree(extract_dir, ignore_errors=True)


def inspect_any_file_or_archive(filepath: str) -> str:
    """Soi cấu trúc cho .ipa, file .zip bất kỳ (không nhất thiết có Payload/), hoặc file lẻ."""
    if not os.path.exists(filepath):
        return "Không tìm thấy file trên server."

    lower_name = os.path.basename(filepath).lower()
    if lower_name.endswith(".ipa"):
        return inspect_ipa_structure(filepath)

    if lower_name.endswith(".zip"):
        extract_dir = filepath + "_zip_inspect"
        if os.path.exists(extract_dir):
            shutil.rmtree(extract_dir, ignore_errors=True)
        os.makedirs(extract_dir, exist_ok=True)
        try:
            with zipfile.ZipFile(filepath, "r") as zf:
                zf.extractall(extract_dir)
            rels: List[str] = []
            dylibs: List[str] = []
            for root, _, files in os.walk(extract_dir):
                for fn in sorted(files):
                    rel = os.path.relpath(os.path.join(root, fn), extract_dir)
                    rels.append(rel)
                    if fn.lower().endswith(".dylib"):
                        dylibs.append(rel)
            lines = [
                f"**Báo cáo soi gói ZIP:** `{os.path.basename(filepath)}`",
                f"- Tổng số file: `{len(rels)}` | Dylib: `{len(dylibs)}`",
            ]
            if rels:
                lines.append("- Danh sách file tiêu biểu: " + ", ".join(f"`{x}`" for x in rels[:15]))
            if dylibs:
                lines.append("- Các `.dylib` tìm thấy: " + ", ".join(f"`{x}`" for x in dylibs[:12]))
            return "\n".join(lines)
        except Exception as e:
            return f"Lỗi soi file ZIP: {e}"
        finally:
            shutil.rmtree(extract_dir, ignore_errors=True)

    size_kb = os.path.getsize(filepath) / 1024.0
    lines = [
        f"**Thông tin tệp:** `{os.path.basename(filepath)}` (`{size_kb:.1f} KB`)",
    ]
    if lower_name.endswith(".dylib"):
        macho = inspect_macho_dependencies(filepath)
        if macho.get("error"):
            lines.append(f"- Mach-O: `{macho['error']}`")
        else:
            lines.append(f"- Archs: `{', '.join(macho.get('archs') or []) or 'N/A'}`")
            if macho.get("suspicious_libs"):
                lines.append("- Liên kết đáng chú ý: " + ", ".join(f"`{x}`" for x in macho["suspicious_libs"][:12]))
    else:
        try:
            with open(filepath, "rb") as fh:
                raw = fh.read(4096)
            printable = "".join(
                ch if 32 <= ord(ch) < 127 or ch in "\r\n\t" else "."
                for ch in raw.decode("utf-8", errors="ignore")
            )
            preview = printable.strip()[:600]
            if preview:
                lines.append("- Xem trước nội dung:\n```\n" + preview + "\n```")
        except Exception:
            pass
    return "\n".join(lines)