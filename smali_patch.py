"""
smali_patch.py — APK (Android) license / premium-check locator & patcher.

Pipeline:  apktool d  ->  locate boolean check methods  ->  rewrite body
           ->  apktool b  ->  zipalign  ->  apksigner (auto debug keystore)

Không cần server build; chỉ dùng apktool / zipalign / apksigner / keytool.

Cách dùng CLI:
    python3 smali_patch.py app.apk                 # patch + sign -> app_cracked.apk
    python3 smali_patch.py app.apk --scan-only     # chỉ liệt kê method nghi vấn
    python3 smali_patch.py app.apk --value 0       # force false
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

# --------------------------------------------------------------------------- #
DEFAULT_KEYWORDS = [
    "isvip", "is_vip", "ispremium", "is_premium", "ispro", "is_pro",
    "ispaid", "is_paid", "islicense", "licens", "islicensed", "isunlocked",
    "isunlock", "unlock", "checklicense", "checkpurchase", "verifylicense",
    "issubscribed", "issubscription", "haspurchased", "ispurchased",
    "isactivated", "isactivate", "istrial", "trial", "isvalid", "verifypurchase",
    "getvip", "getpremium", "getentitlement", "entitlement", "isadfree",
]

SKIP_METHOD_NAMES = {
    "<init>", "<clinit>", "toString", "hashCode", "equals", "onCreate",
    "onResume", "onStart", "onDestroy", "onPause", "onBindViewHolder",
}

METHOD_RE = re.compile(
    r"^\.method\s+(?P<mods>[^\r\n]*?)\s*(?P<name>[^\s(]+)\((?P<params>[^)]*)\)(?P<ret>\S+)\s*$"
)
KEYSTORE_ALIAS = "botcrack"
KEYSTORE_PASS = "botcrack"


@dataclass
class CheckMethod:
    smali_file: str
    class_name: str
    method_name: str
    ret_type: str
    start_line: int
    end_line: int
    body: List[str] = field(default_factory=list)
    keyword: str = ""
    score: int = 0

    @property
    def signature(self) -> str:
        return f"{self.class_name}->{self.method_name}(){self.ret_type}"

    def __str__(self) -> str:
        return (f"`{self.method_name}()` — {self.class_name} "
                f"[{self.ret_type}] kw=`{self.keyword}` score={self.score} "
                f"({os.path.basename(self.smali_file)}:{self.start_line})")


# --------------------------------------------------------------------------- #
def _which(name: str) -> Optional[str]:
    return shutil.which(name)


def _run(cmd: List[str], timeout: int = 600) -> Tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or "") + (p.stderr or "")
        return p.returncode, out.strip()
    except FileNotFoundError:
        return 127, f"Không tìm thấy lệnh: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"Timeout: {' '.join(cmd[:3])}…"
    except Exception as e:  # pragma: no cover
        return 1, f"Lỗi chạy {cmd[0]}: {e}"


def _smali_roots(decoded_dir: str) -> List[str]:
    roots = []
    for name in sorted(os.listdir(decoded_dir)):
        p = os.path.join(decoded_dir, name)
        if os.path.isdir(p) and (name == "smali" or re.fullmatch(r"smali_classes\d+", name)):
            roots.append(p)
    return roots


def _class_name_from_path(smali_root: str, path: str) -> str:
    rel = os.path.relpath(path, smali_root)
    rel = rel[:-len(".smali")] if rel.endswith(".smali") else rel
    return "L" + rel.replace(os.sep, "/") + ";"


def _parse_methods(smali_file: str, smali_root: str) -> List[CheckMethod]:
    try:
        with open(smali_file, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except Exception:
        return []

    cls = _class_name_from_path(smali_root, smali_file)
    out: List[CheckMethod] = []
    i = 0
    n = len(lines)
    while i < n:
        m = METHOD_RE.match(lines[i])
        if not m:
            i += 1
            continue
        start = i
        name = m.group("name")
        ret = m.group("ret")
        body: List[str] = []
        j = i + 1
        while j < n and not lines[j].strip().startswith(".end method"):
            body.append(lines[j])
            j += 1
        out.append(CheckMethod(
            smali_file=smali_file, class_name=cls, method_name=name,
            ret_type=ret, start_line=start, end_line=j, body=body,
        ))
        i = j + 1
    return out


def scan_decoded(decoded_dir: str, keywords: Optional[Iterable[str]] = None,
                 max_results: int = 200) -> Tuple[List[CheckMethod], str]:
    """Liệt kê các method boolean/int nghi vấn check license trong cây smali."""
    kws = [k.strip().lower() for k in (keywords or DEFAULT_KEYWORDS) if k and k.strip()]
    roots = _smali_roots(decoded_dir)
    logs = [f"- Thư mục smali: {len(roots)} nhánh"]
    if not roots:
        return [], "- Không thấy `smali/` sau khi decode."

    hits: List[CheckMethod] = []
    scanned = 0
    for root in roots:
        for dirpath, _, files in os.walk(root):
            for fn in files:
                if not fn.endswith(".smali"):
                    continue
                scanned += 1
                full = os.path.join(dirpath, fn)
                for meth in _parse_methods(full, root):
                    if meth.method_name in SKIP_METHOD_NAMES:
                        continue
                    if meth.ret_type not in ("Z", "I", "Ljava/lang/Boolean;"):
                        continue
                    low = meth.method_name.lower()
                    kw = next((k for k in kws if k in low), "")
                    if not kw:
                        continue
                    body_txt = "\n".join(meth.body)
                    if "native" in body_txt[:40].lower():
                        continue
                    if not meth.body:
                        continue
                    score = 10
                    if meth.ret_type == "Z":
                        score += 6
                    if kw in low[:4] or low.startswith("is"):
                        score += 4
                    if re.search(r"const(?:/4|/16)?\s+\w+,\s*0x0", body_txt):
                        score += 3
                    if not re.search(r"invoke-", body_txt):
                        score += 2
                    if len(meth.body) <= 12:
                        score += 2
                    meth.body = meth.body
                    meth.keyword = kw
                    meth.score = score
                    hits.append(meth)

    hits.sort(key=lambda x: (-x.score, x.class_name, x.method_name))
    hits = hits[:max_results]
    logs.append(f"- Đã quét `{scanned}` file smali, thấy `{len(hits)}` method nghi vấn.")
    return hits, "\n".join(logs)


# --------------------------------------------------------------------------- #
def patch_method(meth: CheckMethod, value: int = 1) -> Tuple[bool, str]:
    """Ghi lại body method thành `const/4 v0, value ; return v0`."""
    try:
        with open(meth.smali_file, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except Exception as e:
        return False, f"không đọc được {meth.smali_file}: {e}"

    header = lines[meth.start_line]
    if re.search(r"\b(abstract|native)\b", header):
        return False, "method abstract/native — không có body"

    bool_ret = meth.ret_type == "Z"
    if not bool_ret and meth.ret_type not in ("I", "Ljava/lang/Boolean;"):
        return False, f"kiểu trả `{meth.ret_type}` không hỗ trợ"

    if meth.ret_type == "Ljava/lang/Boolean;":
        new_body = [
            "    .locals 1",
            "",
            (f"    const/4 v0, 0x1" if value else "    const/4 v0, 0x0"),
            "",
            "    invoke-static {v0}, Ljava/lang/Boolean;->valueOf(Z)Ljava/lang/Boolean;",
            "",
            "    move-result-object v0",
            "",
            "    return-object v0",
        ]
    else:
        new_body = [
            "    .locals 1",
            "",
            "    const/4 v0, 0x1" if value else "    const/4 v0, 0x0",
            "",
            "    return v0",
        ]

    patched = lines[:meth.start_line + 1] + new_body + [".end method"] + lines[meth.end_line + 1:]
    try:
        with open(meth.smali_file, "w", encoding="utf-8") as fh:
            fh.write("\n".join(patched) + "\n")
    except Exception as e:
        return False, f"không ghi được: {e}"
    return True, f"`{meth.method_name}()` → return {value}"


def patch_all(decoded_dir: str, keywords: Optional[Iterable[str]] = None,
              value: int = 1, max_patch: int = 60) -> Tuple[int, str]:
    hits, log = scan_decoded(decoded_dir, keywords)
    if not hits:
        return 0, log + "\n- Không có gì để patch."

    patched = 0
    details: List[str] = [log, "", "**Đã patch:**"]
    for meth in hits:
        if patched >= max_patch:
            break
        ok, info = patch_method(meth, value)
        if ok:
            patched += 1
            details.append(f"- {info}  ←  `{meth.class_name.split('/')[-1]}`")
    details.append(f"\nTổng: `{patched}` method đã ép trả `{value}`.")
    return patched, "\n".join(details)


# --------------------------------------------------------------------------- #
def ensure_keystore(ks_path: str, ks_pass: Optional[str] = None,
                   alias: Optional[str] = None,
                   key_pass: Optional[str] = None) -> Tuple[bool, str]:
    passw = ks_pass or KEYSTORE_PASS
    al = alias or KEYSTORE_ALIAS
    kp = key_pass or passw
    if os.path.isfile(ks_path):
        return True, "dùng keystore có sẵn"
    if not _which("keytool"):
        return False, "thiếu `keytool` (cần JDK)"
    rc, out = _run([
        "keytool", "-genkeypair", "-keystore", ks_path, "-storepass", passw,
        "-keypass", kp, "-alias", al, "-keyalg", "RSA",
        "-keysize", "2048", "-validity", "10000",
        "-dname", "CN=BotCrack, OU=Dev, O=Dev, L=HN, S=HN, C=VN",
    ], timeout=120)
    if rc != 0 or not os.path.isfile(ks_path):
        return False, f"tạo keystore lỗi: {out[-400:]}"
    return True, "đã tạo debug keystore"


def crack_apk(apk_path: str, out_dir: str, keywords: Optional[Iterable[str]] = None,
              value: int = 1, scan_only: bool = False,
              patch_native: bool = True,
              keystore: Optional[str] = None) -> Tuple[bool, str, Optional[str]]:
    """Decode → patch smali (+ .so nếu có) → rebuild → zipalign → sign."""
    if not _which("apktool"):
        return False, "Thiếu `apktool` trên server.", None
    if not os.path.isfile(apk_path):
        return False, f"Không thấy file: {apk_path}", None

    os.makedirs(out_dir, exist_ok=True)
    base = os.path.splitext(os.path.basename(apk_path))[0]
    work = os.path.join(out_dir, f".crack_{base}")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, exist_ok=True)
    dec = os.path.join(work, "decoded")
    logs: List[str] = [f"**Crack `{os.path.basename(apk_path)}`**"]

    try:
        rc, out = _run(["apktool", "d", "-f", "-q", "-o", dec, apk_path], timeout=900)
        if rc != 0 or not os.path.isdir(dec):
            return False, "Giải nén APK thất bại:\n```\n" + out[-800:] + "\n```", None
        logs.append("- Giải nén + decode smali: OK")

        hits, scan_log = scan_decoded(dec, keywords)
        logs.append(scan_log)
        if hits:
            logs.append("\n**Ứng viên hàng đầu:**")
            for h in hits[:12]:
                logs.append(f"- {h}")

        if scan_only:
            return True, "\n".join(logs), None

        patched, patch_log = patch_all(dec, keywords, value)
        logs.append(patch_log)

        # native libs (Unity / Flutter / native license check)
        if patch_native:
            n_so = 0
            for dirpath, _, files in os.walk(dec):
                for fn in files:
                    if fn.endswith(".so"):
                        n_so += 1
            if n_so:
                logs.append(
                    f"- Thấy `{n_so}` file `.so` (nếu license check nằm ở native "
                    "→ dùng `macho_patch.py`/ARM patch riêng)"
                )

        unsigned = os.path.join(work, f"{base}_unsigned.apk")
        rc, out = _run(["apktool", "b", "-q", dec, "-o", unsigned], timeout=900)
        if rc != 0 or not os.path.isfile(unsigned):
            return False, "\n".join(logs) + "\n\nBuild lại thất bại:\n```\n" + out[-800:] + "\n```", None
        logs.append("- Build lại APK: OK")

        aligned = os.path.join(work, f"{base}_aligned.apk")
        if _which("zipalign"):
            rc, out = _run(["zipalign", "-p", "-f", "4", unsigned, aligned], timeout=300)
            if rc != 0:
                shutil.copyfile(unsigned, aligned)
                logs.append("- zipalign lỗi → dùng bản chưa align")
            else:
                logs.append("- zipalign 4B: OK")
        else:
            shutil.copyfile(unsigned, aligned)

        signed = os.path.join(out_dir, f"{base}_cracked.apk")
        ks = keystore or os.path.join(os.environ.get("DATA_DIR", "/tmp"), ".botcrack.keystore")
        ks_ok, ks_msg = ensure_keystore(ks)
        logs.append(f"- Keystore: {ks_msg}")
        if _which("apksigner") and ks_ok:
            rc, out = _run([
                "apksigner", "sign", "--ks", ks, "--ks-pass", f"pass:{KEYSTORE_PASS}",
                "--key-pass", f"pass:{KEYSTORE_PASS}", "--ks-key-alias", KEYSTORE_ALIAS,
                "--out", signed, aligned,
            ], timeout=300)
            if rc != 0 or not os.path.isfile(signed):
                shutil.copyfile(aligned, signed)
                logs.append("- apksigner lỗi → giữ APK chưa ký (cần tự ký lại)")
            else:
                logs.append("- apksigner v1+v2: OK")
        else:
            shutil.copyfile(aligned, signed)
            logs.append("- Không ký được (thiếu apksigner/keystore)")

        if patched == 0:
            logs.append("\n⚠️ Không patch được method nào — chỉ đóng gói lại bản gốc.")

        sz = os.path.getsize(signed) / (1024 * 1024)
        logs.append(f"\n✅ Xuất: `{os.path.basename(signed)}` ({sz:.2f} MB)")
        return True, "\n".join(logs), signed
    except Exception as e:
        return False, "\n".join(logs) + f"\n\nLỗi: {e}", None
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------------------- #
def gen_frida_script(hits: List[CheckMethod], value: int = 1) -> str:
    """Sinh Frida script hook các method boolean tìm được (không cần rebuild)."""
    lines = [
        "// Frida — force license/premium checks",
        "Java.perform(function () {",
    ]
    seen = set()
    for h in hits[:40]:
        if h.class_name in seen:
            continue
        seen.add(h.class_name)
        jcls = h.class_name[1:-1].replace("/", ".")
        lines += [
            "  try {",
            f"    var C = Java.use('{jcls}');",
        ]
        if h.ret_type == "Z":
            lines += [
                f"    C.{h.method_name}.implementation = function () {{",
                f"      console.log('[+] {jcls}.{h.method_name} -> {value}');",
                f"      return {str(bool(value)).lower()};",
                "    };",
            ]
        else:
            lines += [
                f"    C.{h.method_name}.implementation = function () {{ return {value}; }};",
            ]
        lines += ["  } catch (e) {}", ]
    lines += ["});", ""]
    return "\n".join(lines)


def main(argv: List[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="APK license-check locator/patcher")
    ap.add_argument("apk_pos", nargs="?", help="đường dẫn APK (vị trí)")
    ap.add_argument("--apk", dest="apk_opt")
    ap.add_argument("--out", "--outdir", dest="out_dir", default=None)
    ap.add_argument("--scan-only", action="store_true")
    ap.add_argument("--value", type=int, default=1)
    ap.add_argument("--keystore", default=None)
    ap.add_argument("--ks-pass", default=None)
    ap.add_argument("--key-pass", default=None)
    ap.add_argument("--alias", default=None)
    ap.add_argument("--frida", action="store_true", help="chỉ sinh script Frida")
    a = ap.parse_args(argv[1:])

    apk = a.apk_opt or a.apk_pos
    if not apk:
        print(__doc__)
        return 1
    if not os.path.isfile(apk):
        print(f"Không thấy file: {apk}")
        return 2

    global KEYSTORE_ALIAS, KEYSTORE_PASS
    out_dir = a.out_dir or os.path.dirname(os.path.abspath(apk))
    ks_path = a.keystore
    if ks_path:
        os.makedirs(os.path.dirname(os.path.abspath(ks_path)) or ".", exist_ok=True)
        ks = os.path.abspath(ks_path)
    else:
        ks = os.path.join(os.environ.get("DATA_DIR", "/tmp"), ".botcrack.keystore")
    ok, msg = ensure_keystore(
        ks, ks_pass=a.ks_pass, alias=a.alias, key_pass=a.key_pass
    )
    if a.alias:
        KEYSTORE_ALIAS = a.alias
    if a.ks_pass:
        KEYSTORE_PASS = a.ks_pass
    if not ok:
        print(f"Keystore: {msg}")

    ok, log, path = crack_apk(
        apk, out_dir, scan_only=a.scan_only, value=a.value, keystore=ks,
    )
    print(log)
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
