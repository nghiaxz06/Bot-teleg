import gc
import os
import re
import shutil
import zipfile
from typing import Iterable, List, Optional, Tuple


def remove_path_safe(path: Optional[str]) -> None:
    """Xóa an toàn cả file lẫn thư mục tạm, ép thu hồi bộ nhớ."""
    if not path:
        return
    try:
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.isfile(path):
            os.remove(path)
    finally:
        gc.collect()


def cleanup_ipa_artifacts(
    filepath: str,
    keep_workspaces: bool = False,
) -> List[str]:
    """Dọn sạch các thư mục giải nén/soi tạm sinh ra từ một file IPA/ZIP."""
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

    # Ưu tiên dọn file .ipa / bản mod cũ trước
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


def scan_file_streaming(
    filepath: str,
    pattern: re.Pattern,
    chunk_size: int = 256 * 1024,
    max_scan_bytes: int = 40 * 1024 * 1024,
) -> List[str]:
    """Quét chuỗi theo từng chunk nhỏ để không phình RAM khi gặp file lớn."""
    matches: List[str] = []
    try:
        if os.path.getsize(filepath) > max_scan_bytes:
            return matches
    except OSError:
        return matches

    overlap = b""
    with open(filepath, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            buf = overlap + chunk
            for raw in re.findall(rb"[ -~]{5,180}", buf):
                s = raw.decode("ascii", errors="ignore")
                if pattern.search(s):
                    matches.append(s[:120])
                    if len(matches) >= 15:
                        return matches
            overlap = buf[-256:]
    return matches


def extract_ipa_and_cleanup_template(filepath: str, out_ipa: str) -> Tuple[bool, str]:
    """Mẫu luồng xử lý IPA: giải nén -> thao tác -> đóng gói -> luôn xóa thư mục tạm."""
    extract_dir = filepath + "_extract"
    remove_path_safe(extract_dir)
    os.makedirs(extract_dir, exist_ok=True)
    try:
        with zipfile.ZipFile(filepath, "r") as zf:
            zf.extractall(extract_dir)

        # ... thao tác sửa file/binary bên trong extract_dir tại đây ...

        with zipfile.ZipFile(out_ipa, "w", zipfile.ZIP_DEFLATED) as out_zf:
            for root, _, files in os.walk(extract_dir):
                for fn in files:
                    full_p = os.path.join(root, fn)
                    out_zf.write(full_p, os.path.relpath(full_p, extract_dir))
        return True, f"Đã xuất `{os.path.basename(out_ipa)}` và dọn thư mục tạm."
    except Exception as e:
        return False, f"Lỗi xử lý IPA: {e}"
    finally:
        remove_path_safe(extract_dir)