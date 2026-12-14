import gc
import os
import re
import shutil
import zipfile
from typing import Iterable, List, Optional, Tuple

try:
    import lief  # type: ignore
except Exception:
    lief = None

KEY_PATTERNS = re.compile(
    r"(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer|private[_-]?key|"
    r"license|lic[_-]?key|trial|premium|vip|pro|subscription|entitlement|receipt|appstore|"
    r"firebase|supabase|stripe|aws_|sk_live|pk_live|ghp_|aiza)",
    re.IGNORECASE,
)
URL_REGEX = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,200}")
DEFAULT_PATCH_KEYWORDS = ["isvip", "is_vip", "vip", "pro", "premium", "license", "licensed", "checklicense", "unlock", "trial"]
ARM64_RET_1_HEX = bytes.fromhex("20008052c0035fd6")  # mov w0, #1 ; ret
ARM64_RET_0_HEX = bytes.fromhex("00008052c0035fd6")  # mov w0, #0 ; ret


def remove_path_safe(path: Optional[str]) -> None:
    """Xóa an toàn cả file lẫn thư mục tạm và thu hồi bộ nhớ."""
    if not path:
        return
    try:
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.isfile(path):
            os.remove(path)
    finally:
        gc.collect()


def cleanup_ipa_artifacts(filepath: str, keep_workspaces: bool = False) -> List[str]:
    """Dọn các thư mục giải nén/soi tạm sinh ra từ một file IPA/ZIP."""
    cleaned: List[str] = []
    suffixes = ["_extract", "_zip_inspect"]
    if not keep_workspaces:
        suffixes.append("_work")

    for sfx in suffixes:
        target = filepath + sfx
        if os.path.exists(target):
            remove_path_safe(target)
            cleaned.append(os.path.basename(target))
    return cleaned


def enforce_disk_budget(
    upload_dir: str,
    max_bytes: int,
    protected_paths: Optional[Iterable[str]] = None,
) -> List[str]:
    """Xóa file cũ nhất khi tổng dung lượng thư mục vượt max_bytes."""
    protected = {os.path.abspath(p) for p in (protected_paths or []) if p}
    removed: List[str] = []
    if not os.path.isdir(upload_dir):
        return removed

    files_info: List[Tuple[float, str, int]] = []
    total = 0
    for name in os.listdir(upload_dir):
        fp = os.path.join(upload_dir, name)
        if not os.path.isfile(fp):
            continue
        try:
            st = os.stat(fp)
            total += st.st_size
            files_info.append((st.st_mtime, fp, st.st_size))
        except OSError:
            continue

    if total <= max_bytes:
        return removed

    files_info.sort(key=lambda item: (0 if item[1].lower().endswith(".ipa") else 1, item[0]))
    for _, fp, sz in files_info:
        if total <= max_bytes:
            break
        if os.path.abspath(fp) in protected:
            continue
        remove_path_safe(fp)
        total -= sz
        removed.append(os.path.basename(fp))
    return removed


def cleanup_upload_dir(upload_dir: str, max_bytes: int, keep_file: Optional[str] = None) -> None:
    if not os.path.isdir(upload_dir):
        return
    protected = {os.path.abspath(keep_file)} if keep_file else set()
    total = 0
    items: List[Tuple[float, str, int]] = []
    for name in os.listdir(upload_dir):
        fp = os.path.join(upload_dir, name)
        if os.path.isdir(fp):
            continue
        try:
            st = os.stat(fp)
            total += st.st_size
            items.append((st.st_mtime, fp, st.st_size))
        except OSError:
            continue

    items.sort(key=lambda x: x[0])
    for _, fp, sz in items:
        if total <= max_bytes:
            break
        if os.path.abspath(fp) in protected:
            continue
        remove_path_safe(fp)
        total -= sz


def _safe_extract_zip(archive_path: str, dest_dir: str) -> Tuple[bool, str]:
    remove_path_safe(dest_dir)
    os.makedirs(dest_dir, exist_ok=True)
    abs_dest = os.path.abspath(dest_dir)
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                target_path = os.path.abspath(os.path.join(abs_dest, info.filename))
                if not target_path.startswith(abs_dest + os.sep) and target_path != abs_dest:
                    continue
                if info.is_dir():
                    os.makedirs(target_path, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(target_path), exist_ok=True)
                    with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        return True, "OK"
    except Exception as e:
        return False, f"Lỗi giải nén `{os.path.basename(archive_path)}`: {e}"


def extract_ipa(ipa_path: str) -> Tuple[Optional[str], str]:
    extract_dir = ipa_path + "_extract"
    ok, err = _safe_extract_zip(ipa_path, extract_dir)
    if not ok:
        return None, err
    payload_dir = os.path.join(extract_dir, "Payload")
    if not os.path.isdir(payload_dir):
        return extract_dir, "Không thấy thư mục `Payload/`."
    apps = [d for d in os.listdir(payload_dir) if d.endswith(".app")]
    if not apps:
        return extract_dir, "Không tìm thấy gói `.app` trong `Payload/`."
    return extract_dir, os.path.join(payload_dir, apps[0])


def get_ipa_workspace_dir(ipa_path: str) -> str:
    return ipa_path + "_work"


def unpack_ipa_workspace(ipa_path: str) -> Tuple[bool, str]:
    ws_dir = get_ipa_workspace_dir(ipa_path)
    ok, err = _safe_extract_zip(ipa_path, ws_dir)
    if not ok:
        return False, err
    file_count = 0
    for _, _, files in os.walk(ws_dir):
        file_count += len(files)
    return True, f"Đã giải nén `{os.path.basename(ipa_path)}` vào workspace (`{file_count}` file)."


def list_workspace_files(ipa_path: str, ext_filter: str = "") -> str:
    ws_dir = get_ipa_workspace_dir(ipa_path)
    if not os.path.isdir(ws_dir):
        ok, info = unpack_ipa_workspace(ipa_path)
        if not ok:
            return info

    ext = ext_filter.strip().lower()
    if ext and not ext.startswith("."):
        ext = "." + ext

    rows: List[str] = []
    for root, _, files in os.walk(ws_dir):
        for fn in sorted(files):
            if ext and not fn.lower().endswith(ext):
                continue
            full_p = os.path.join(root, fn)
            rel_p = os.path.relpath(full_p, ws_dir)
            try:
                sz_kb = os.path.getsize(full_p) / 1024.0
            except OSError:
                sz_kb = 0.0
            rows.append(f"- `{rel_p}` ({sz_kb:.1f} KB)")
            if len(rows) >= 80:
                break
        if len(rows) >= 80:
            break

    if not rows:
        return f"Không có file nào khớp bộ lọc `{ext or 'tất cả'}` trong workspace."
    return f"**File trong workspace (`{ext or 'tất cả'}`):**\n" + "\n".join(rows)


def search_in_workspace(ipa_path: str, keyword: str) -> str:
    ws_dir = get_ipa_workspace_dir(ipa_path)
    if not os.path.isdir(ws_dir):
        ok, info = unpack_ipa_workspace(ipa_path)
        if not ok:
            return info

    kw = (keyword or "").strip()
    if not kw:
        return "Từ khóa tìm kiếm rỗng."
    kw_bytes = kw.encode("utf-8", errors="ignore")
    hits: List[str] = []

    for root, _, files in os.walk(ws_dir):
        for fn in sorted(files):
            full_p = os.path.join(root, fn)
            rel_p = os.path.relpath(full_p, ws_dir)
            try:
                sz = os.path.getsize(full_p)
                if sz > 35 * 1024 * 1024:
                    continue
                with open(full_p, "rb") as fh:
                    data = fh.read()
                idx = data.lower().find(kw_bytes.lower())
                if idx != -1:
                    start = max(0, idx - 24)
                    end = min(len(data), idx + len(kw_bytes) + 48)
                    snippet = re.sub(r"[^ -~]", ".", data[start:end].decode("latin-1", errors="ignore"))
                    hits.append(f"- `{rel_p}` @ `0x{idx:x}`: `{snippet}`")
                    if len(hits) >= 25:
                        break
            except Exception:
                continue
        if len(hits) >= 25:
            break

    if not hits:
        return f"Không tìm thấy `{kw}` trong workspace."
    return f"**Kết quả tìm `{kw}`:**\n" + "\n".join(hits)


def patch_workspace_hex_or_file(ipa_path: str, rel_path: str, old_hex: str, new_hex: str) -> str:
    ws_dir = get_ipa_workspace_dir(ipa_path)
    if not os.path.isdir(ws_dir):
        ok, info = unpack_ipa_workspace(ipa_path)
        if not ok:
            return info

    rel_clean = rel_path.lstrip("/\\")
    target = os.path.abspath(os.path.join(ws_dir, rel_clean))
    if not target.startswith(os.path.abspath(ws_dir) + os.sep) or not os.path.isfile(target):
        return f"Không tìm thấy `{rel_clean}` trong workspace."

    try:
        old_b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", old_hex))
        new_b = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", new_hex))
    except Exception:
        return "Chuỗi hex cũ/mới không hợp lệ."

    if not old_b:
        return "old_hex rỗng."
    if len(old_b) != len(new_b):
        return f"Độ dài hex phải bằng nhau (old={len(old_b)} bytes, new={len(new_b)} bytes)."

    with open(target, "rb") as fh:
        data = fh.read()
    count = data.count(old_b)
    if count == 0:
        return f"Không thấy mẫu hex `{old_b.hex()}` trong `{rel_clean}`."

    patched = data.replace(old_b, new_b)
    with open(target, "wb") as fh:
        fh.write(patched)
    return f"Đã thay thế `{count}` vị trí trong `{rel_clean}` (`{old_b.hex()}` -> `{new_b.hex()}`)."


def pack_workspace_to_ipa(ipa_path: str, out_dir: str, max_bytes: int) -> Tuple[bool, str, Optional[str]]:
    ws_dir = get_ipa_workspace_dir(ipa_path)
    if not os.path.isdir(ws_dir):
        return False, "Workspace chưa được giải nén. Hãy chạy unpack trước.", None

    enforce_disk_budget(out_dir, max_bytes, protected_paths=[ipa_path])
    base_name = os.path.splitext(os.path.basename(ipa_path))[0]
    out_path = os.path.join(out_dir, f"repacked_{base_name}.ipa")
    remove_path_safe(out_path)

    try:
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(ws_dir):
                for fn in sorted(files):
                    full_p = os.path.join(root, fn)
                    rel_p = os.path.relpath(full_p, ws_dir)
                    zf.write(full_p, rel_p)
        sz_mb = os.path.getsize(out_path) / (1024 * 1024)
        return True, f"Đã đóng gói `{os.path.basename(out_path)}` (`{sz_mb:.2f} MB`).", out_path
    except Exception as e:
        remove_path_safe(out_path)
        return False, f"Lỗi đóng gói IPA: {e}", None


def inspect_ipa_structure(ipa_path: str) -> str:
    try:
        with zipfile.ZipFile(ipa_path, "r") as zf:
            names = zf.namelist()
        app_names = sorted({n.split("/")[1] for n in names if n.startswith("Payload/") and len(n.split("/")) > 1 and n.split("/")[1].endswith(".app")})
        dylibs = sorted({os.path.basename(n) for n in names if n.lower().endswith(".dylib")})[:12]
        frameworks = sorted({n.split(".framework/")[0].split("/")[-1] + ".framework" for n in names if ".framework/" in n})[:12]
        return (
            f"File: `{os.path.basename(ipa_path)}` | Tổng entry: `{len(names)}`\n"
            f"App: `{', '.join(app_names) or 'N/A'}`\n"
            f"Dylibs: `{', '.join(dylibs) or 'Không có'}`\n"
            f"Frameworks: `{', '.join(frameworks) or 'Không có'}`"
        )
    except Exception as e:
        return f"Không đọc được cấu trúc IPA: {e}"


def inspect_any_file_or_archive(filepath: str) -> str:
    name = os.path.basename(filepath)
    lower = name.lower()
    try:
        sz_kb = os.path.getsize(filepath) / 1024.0
    except OSError:
        sz_kb = 0.0

    if lower.endswith((".ipa", ".zip", ".apk")):
        inspect_dir = filepath + "_zip_inspect"
        ok, err = _safe_extract_zip(filepath, inspect_dir)
        try:
            if not ok:
                return f"**Soi lưu trữ `{name}` (`{sz_kb:.1f} KB`):**\n{err}"
            entries: List[str] = []
            for root, _, files in os.walk(inspect_dir):
                for fn in sorted(files):
                    rel = os.path.relpath(os.path.join(root, fn), inspect_dir)
                    entries.append(f"- `{rel}`")
                    if len(entries) >= 35:
                        break
                if len(entries) >= 35:
                    break
            body = "\n".join(entries) if entries else "(không có file)"
            return f"**Cấu trúc tệp `{name}` (`{sz_kb:.1f} KB`):**\n{body}"
        finally:
            remove_path_safe(inspect_dir)

    with open(filepath, "rb") as fh:
        raw = fh.read(4096)
    magic = raw[:8].hex()
    text_preview = re.sub(r"[^\x09\x0a\x0d -~]", ".", raw.decode("latin-1", errors="ignore"))[:1200]
    return (
        f"**Thông tin tệp `{name}` (`{sz_kb:.1f} KB`):**\n"
        f"- Magic bytes: `{magic}`\n"
        f"- Xem trước:\n```\n{text_preview}\n```"
    )


def deep_scan_for_keys(extract_dir: str) -> str:
    found_keys: List[str] = []
    found_urls: List[str] = []
    found_dylibs: List[str] = []

    for root, _, files in os.walk(extract_dir):
        for fn in sorted(files):
            full_p = os.path.join(root, fn)
            rel_p = os.path.relpath(full_p, extract_dir)
            if fn.lower().endswith(".dylib"):
                found_dylibs.append(rel_p)
            try:
                if os.path.getsize(full_p) > 25 * 1024 * 1024:
                    continue
                with open(full_p, "rb") as fh:
                    data = fh.read()
                for m in re.findall(rb"[A-Za-z0-9_./:-]{6,140}", data):
                    s = m.decode("ascii", errors="ignore")
                    if KEY_PATTERNS.search(s) and len(found_keys) < 20:
                        item = f"`{rel_p}`: `{s[:100]}`"
                        if item not in found_keys:
                            found_keys.append(item)
                    for u in URL_REGEX.findall(s):
                        if u not in found_urls and len(found_urls) < 20:
                            found_urls.append(u)
            except Exception:
                continue

    lines = ["**Kết quả quét sâu IPA:**\n"]
    lines.append(f"**Dylibs ({len(found_dylibs)}):**\n" + ("\n".join(f"- `{d}`" for d in found_dylibs[:15]) or "- Không có"))
    lines.append(f"\n**Chuỗi nghi vấn Key/License/Auth ({len(found_keys)}):**\n" + ("\n".join(f"- {k}" for k in found_keys) or "- Không thấy"))
    lines.append(f"\n**URLs ({len(found_urls)}):**\n" + ("\n".join(f"- `{u}`" for u in found_urls) or "- Không thấy"))
    return "\n".join(lines)


def _patch_macho_with_lief(binary_path: str, keywords: List[str]) -> Tuple[bool, str]:
    if lief is None:
        return False, "Thiếu thư viện `lief` trên server."
    try:
        fat = lief.parse(binary_path)
        if fat is None:
            return False, "Không parse được Mach-O."

        targets = list(fat) if hasattr(fat, "__iter__") and not hasattr(fat, "functions") else [fat]
        patched_total = 0

        for macho in targets:
            funcs = getattr(macho, "functions", None) or []
            for fn in funcs:
                fname = (getattr(fn, "name", "") or "").lower()
                addr = int(getattr(fn, "address", 0) or 0)
                size = int(getattr(fn, "size", 0) or 0)
                if addr <= 0 or size < 8:
                    continue
                if any(kw in fname for kw in keywords):
                    try:
                        macho.patch_address(addr, list(ARM64_RET_1_HEX))
                        patched_total += 1
                    except Exception:
                        continue

        if patched_total > 0:
            fat.write(binary_path)
            return True, f"LIEF đã patch `{patched_total}` symbol khớp từ khóa."
        return False, "Không tìm thấy symbol hàm khớp từ khóa để patch tự động."
    except Exception as e:
        return False, f"Lỗi LIEF patch: {e}"


def auto_patch_and_repack(
    ipa_path: str,
    out_dir: str,
    max_bytes: int,
    max_mb: int,
    keywords: Optional[List[str]] = None,
) -> Tuple[str, Optional[str]]:
    extract_dir, app_or_err = extract_ipa(ipa_path)
    if not extract_dir:
        return f"Lỗi giải nén IPA: {app_or_err}", None

    kws = [k.strip().lower() for k in (keywords or DEFAULT_PATCH_KEYWORDS) if k and k.strip()]
    logs: List[str] = [f"Đã giải nén `{os.path.basename(ipa_path)}` (budget `{max_mb} MB`)."]

    patched_any = False
    for root, _, files in os.walk(extract_dir):
        for fn in sorted(files):
            full_p = os.path.join(root, fn)
            if fn.lower().endswith(".dylib") or os.path.dirname(full_p).endswith(".app"):
                try:
                    with open(full_p, "rb") as fh:
                        magic = fh.read(4)
                    if magic in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xbe\xba\xfe\xca"):
                        ok_p, info_p = _patch_macho_with_lief(full_p, kws)
                        if ok_p:
                            patched_any = True
                            logs.append(f"- `{os.path.relpath(full_p, extract_dir)}`: {info_p}")
                except Exception:
                    continue

    if not patched_any:
        logs.append("- Chưa tự động sửa được hàm nào bằng LIEF; tiến hành đóng gói lại bản hiện tại.")

    enforce_disk_budget(out_dir, max_bytes, protected_paths=[ipa_path])
    out_path = os.path.join(out_dir, f"patched_{os.path.basename(ipa_path)}")
    remove_path_safe(out_path)

    try:
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(extract_dir):
                for fn in sorted(files):
                    full_p = os.path.join(root, fn)
                    zf.write(full_p, os.path.relpath(full_p, extract_dir))
        logs.append(f"Đã xuất `{os.path.basename(out_path)}`.")
        return "\n".join(logs), out_path
    except Exception as e:
        remove_path_safe(out_path)
        return "\n".join(logs) + f"\nLỗi đóng gói: {e}", None
    finally:
        remove_path_safe(extract_dir) 