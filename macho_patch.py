"""
macho_patch.py — Mach-O (iOS) license-check locator & patcher.

Không phụ thuộc LIEF: tự parse fat/thin Mach-O, tìm string xref bằng Capstone,
xác định hàm check (isVip / isPro / license / receipt ...) rồi patch thật:

  * force-return  (mov w0,#1 ; ret  |  mov w0,#0 ; ret)
  * force-branch  (đổi cbz/cbnz/tbz/tbnz/b.cond -> b vô điều kiện)
  * nop-range     (khử anti-debug / ptrace / sysctl check)

Hỗ trợ: arm64, arm64e (cùng encoding cho mov/ret/b), armv7 + thumb (chỉ force-return).
Phát hiện được binary còn mã hoá (LC_ENCRYPTION_INFO_64 cryptid=1) để báo cần decrypt trước.
"""

from __future__ import annotations

import os
import plistlib
import re
import struct
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

try:
    from capstone import CS_ARCH_ARM, CS_ARCH_ARM64, CS_MODE_ARM, CS_MODE_THUMB, Cs
    from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG
    HAS_CAPSTONE = True
except Exception:  # pragma: no cover
    HAS_CAPSTONE = False

FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF

LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C

CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 0x0100000C

# --- encoding helpers -------------------------------------------------------
ARM64_MOV_W0_1_RET = bytes.fromhex("20008052c0035fd6")  # mov w0,#1 ; ret
ARM64_MOV_W0_0_RET = bytes.fromhex("00008052c0035fd6")  # mov w0,#0 ; ret
ARM64_MOV_X0_1_RET = bytes.fromhex("200080d2c0035fd6")  # mov x0,#1 ; ret
ARM64_NOP = bytes.fromhex("1f2003d5")
THUMB_MOV_R0_1_BX_LR = bytes.fromhex("01207047")         # movs r0,#1 ; bx lr
THUMB_MOV_R0_0_BX_LR = bytes.fromhex("00207047")         # movs r0,#0 ; bx lr

DEFAULT_KEYWORDS = [
    "isvip", "is_vip", "vip", "ispro", "is_pro", "premium", "purchase",
    "purchased", "subscri", "entitle", "license", "licensed", "licence",
    "unlock", "trial", "expire", "receipt", "verifyreceipt", "isinapp",
    "hasaccess", "ispaid", "paywall", "freemium", "activated", "activate",
    "creatorsub", "membership", "isvalid",
]


# --- Mach-O model -----------------------------------------------------------
@dataclass
class Section:
    segname: str
    name: str
    addr: int
    size: int
    offset: int

    @property
    def end(self) -> int:
        return self.addr + self.size


@dataclass
class Symbol:
    name: str
    addr: int
    kind: str


@dataclass
class ThinMachO:
    """Một slice Mach-O trong file (fat hoặc thin)."""
    file_offset: int
    cputype: int
    cpusubtype: int
    size: int
    data: bytes                     # nội dung slice (đã cắt)
    sections: List[Section] = field(default_factory=list)
    symbols: List[Symbol] = field(default_factory=list)
    encrypted: bool = False
    slice_index: int = 0

    # ---- virtual address <-> file offset (tương đối trong slice) ----
    def va_to_off(self, va: int) -> Optional[int]:
        for s in self.sections:
            if s.addr <= va < s.end and s.offset:
                return s.offset + (va - s.addr)
        return None

    def read_va(self, va: int, n: int) -> bytes:
        off = self.va_to_off(va)
        if off is None or off + n > len(self.data):
            return b""
        return self.data[off: off + n]

    def cstring_at(self, va: int, limit: int = 220) -> str:
        off = self.va_to_off(va)
        if off is None:
            return ""
        end = self.data.find(b"\x00", off, off + limit)
        if end < 0:
            return ""
        raw = self.data[off:end]
        try:
            return raw.decode("utf-8", errors="ignore")
        except Exception:
            return ""

    def section(self, name: str) -> Optional[Section]:
        for s in self.sections:
            if s.name == name:
                return s
        return None

    def text_section(self) -> Optional[Section]:
        for n in ("__text",):
            s = self.section(n)
            if s and s.size:
                return s
        return None

    def patch_va(self, va: int, payload: bytes) -> bool:
        off = self.va_to_off(va)
        if off is None or off + len(payload) > len(self.data):
            return False
        self.data = self.data[:off] + payload + self.data[off + len(payload):]
        return True

    @property
    def arch_name(self) -> str:
        if self.cputype == CPU_TYPE_ARM64:
            return "arm64e" if (self.cpusubtype & 0x80000000) or self.cpusubtype == 2 else "arm64"
        if self.cputype == CPU_TYPE_ARM:
            return "armv7"
        return hex(self.cputype)

    @property
    def arch_bits(self) -> int:
        return 64 if self.cputype == CPU_TYPE_ARM64 else 32


def _parse_thin(data: bytes, file_offset: int, size: int, idx: int = 0) -> Optional[ThinMachO]:
    if len(data) < 32:
        return None
    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le == MH_MAGIC_64:
        is64, endian = True, "<"
    elif magic_le == MH_MAGIC:
        is64, endian = False, "<"
    elif struct.unpack_from(">I", data, 0)[0] in (MH_MAGIC_64, MH_MAGIC):
        endian = ">"
        is64 = struct.unpack_from(">I", data, 0)[0] == MH_MAGIC_64
    else:
        return None

    cputype, cpusubtype, _ftype, ncmds, _sizeofcmds, _flags = struct.unpack_from(endian + "iiIIII", data, 4)
    macho = ThinMachO(file_offset=file_offset, cputype=cputype, cpusubtype=cpusubtype,
                      size=size, data=data, slice_index=idx)

    off = 32 if is64 else 28
    symtab_off = 0
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        if cmdsize < 8:
            break
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack_from(endian + "I", data, off + 64)[0]
            s_off = off + 72
            for _i in range(nsects):
                if s_off + 80 > len(data):
                    break
                sectname = data[s_off:s_off + 16].split(b"\x00")[0].decode("ascii", "ignore")
                segname = data[s_off + 16:s_off + 32].split(b"\x00")[0].decode("ascii", "ignore")
                addr, sz = struct.unpack_from(endian + "QQ", data, s_off + 32)
                foff = struct.unpack_from(endian + "I", data, s_off + 48)[0]
                if sz and foff:
                    macho.sections.append(Section(segname, sectname, addr, sz, foff))
                s_off += 80
        elif cmd == LC_SEGMENT:
            nsects = struct.unpack_from(endian + "I", data, off + 48)[0]
            s_off = off + 56
            for _i in range(nsects):
                if s_off + 68 > len(data):
                    break
                sectname = data[s_off:s_off + 16].split(b"\x00")[0].decode("ascii", "ignore")
                segname = data[s_off + 16:s_off + 32].split(b"\x00")[0].decode("ascii", "ignore")
                addr, sz = struct.unpack_from(endian + "II", data, s_off + 32)
                foff = struct.unpack_from(endian + "I", data, s_off + 40)[0]
                if sz and foff:
                    macho.sections.append(Section(segname, sectname, addr, sz, foff))
                s_off += 68
        elif cmd == LC_SYMTAB:
            symtab_off, _, _strsize = struct.unpack_from(endian + "III", data, off + 8)
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            cryptid = struct.unpack_from(endian + "I", data, off + 16)[0]
            macho.encrypted = cryptid != 0
        off += cmdsize

    # symbol table (để suy ra biên hàm + tên hàm)
    if symtab_off:
        off2 = 32 if is64 else 28
        for _ in range(ncmds):
            if off2 + 8 > len(data):
                break
            cmd, cmdsize = struct.unpack_from(endian + "II", data, off2)
            if cmdsize < 8:
                break
            if cmd == LC_SYMTAB:
                symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", data, off2 + 8)
                entry = 16 if is64 else 12
                for i in range(min(nsyms, 40000)):
                    p = symoff + i * entry
                    if p + entry > len(data):
                        break
                    if is64:
                        strx, ntype, _nsect, _ndesc, nvalue = struct.unpack_from(endian + "IBBhQ", data, p)
                    else:
                        strx, ntype, _nsect, _ndesc, nvalue = struct.unpack_from(endian + "IBBHI", data, p)
                    if (ntype & 0x0E) not in (0x0E,) and nvalue:
                        s_end = data.find(b"\x00", stroff + strx, stroff + strsize)
                        if s_end > 0:
                            nm = data[stroff + strx:s_end].decode("ascii", "ignore")
                            if nm and not nm.startswith("ltmp"):
                                macho.symbols.append(Symbol(nm, nvalue, "nlist"))
                break
            off2 += cmdsize
        macho.symbols.sort(key=lambda s: s.addr)

    return macho


def parse_macho(path_or_bytes) -> List[ThinMachO]:
    """Trả về danh sách slice (fat -> nhiều slice)."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        blob = bytes(path_or_bytes)
        base = 0
    else:
        with open(path_or_bytes, "rb") as fh:
            blob = fh.read()
        base = 0
    if len(blob) < 8:
        return []
    magic_be = struct.unpack_from(">I", blob, 0)[0]
    slices: List[ThinMachO] = []
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", blob, 4)[0]
        step = 32 if magic_be == FAT_MAGIC_64 else 20
        p = 8
        for i in range(min(nfat, 44)):
            if p + step > len(blob):
                break
            if magic_be == FAT_MAGIC_64:
                cputype, cpusub, foff, fsize = struct.unpack_from(">iiQQ", blob, p)
            else:
                cputype, cpusub, foff, fsize = struct.unpack_from(">iiII", blob, p)
            piece = blob[foff:foff + fsize]
            m = _parse_thin(piece, foff, fsize, i)
            if m:
                slices.append(m)
            p += step
        return slices
    m = _parse_thin(blob, base, len(blob), 0)
    return [m] if m else []


# --- analysis ---------------------------------------------------------------
@dataclass
class CheckCandidate:
    slice_index: int
    arch: str
    func_addr: int
    func_name: str
    keyword: str
    hit_string: str
    xref_addr: int
    branches: List[Tuple[int, int, str]]   # (addr, size, "cond"|"ret"|"nop-able")
    notes: List[str] = field(default_factory=list)
    func_end: int = 0

    def __post_init__(self):
        if not self.func_end:
            self.func_end = self.func_addr + 0x400

    def short(self) -> str:
        name = self.func_name or f"sub_{self.func_addr:x}"
        return f"[{self.arch}] `{name}` @0x{self.func_addr:x} <- \"{self.hit_string[:48]}\" (kw={self.keyword})"


def _disasm(macho: ThinMachO):
    if not HAS_CAPSTONE:
        return None, []
    text = macho.text_section()
    if not text:
        return None, []
    code = macho.read_va(text.addr, text.size)
    if not code:
        return None, []
    if macho.cputype == CPU_TYPE_ARM64:
        md = Cs(CS_ARCH_ARM64, 0)
        md.detail = True
    else:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
    insns = list(md.disasm(code, text.addr))
    return md, insns


def _find_func_bounds(macho: ThinMachO, addr: int, insns: List) -> Tuple[int, int, str]:
    """Trả về (start, end, tên hàm gần nhất)."""
    name = ""
    start = None
    for s in macho.symbols:
        if s.addr <= addr and (start is None or s.addr > start):
            start = s.addr
            name = s.name
    text = macho.text_section()
    if start is None:
        # heuristic: lùi tìm prologue (stp x29,x30 | sub sp,sp,# | pacibsp)
        idx = None
        for i, ins in enumerate(insns):
            if ins.address == addr:
                idx = i
                break
        if idx is None:
            idx = max(0, len(insns) - 1)
        cand = []
        for j in range(idx, max(-1, idx - 600), -1):
            m = insns[j].mnemonic
            op = insns[j].op_str
            if m in ("ret", "b") and j < idx:
                cand.append(insns[j + 1].address if j + 1 <= idx else addr)
                break
            if m in ("stp", "pacibsp", "bti") and "sp" in op or m == "sub" and op.startswith("sp,"):
                cand.append(insns[j].address)
        start = cand[0] if cand else max(text.addr if text else addr, addr - 0x400)
    # end = symbol kế tiếp hoặc kết thúc __text
    end = None
    for s in macho.symbols:
        if s.addr > start:
            end = s.addr
            break
    if end is None:
        end = (text.end if text else start + 0x10000)
    return start, min(end, text.end if text else end), name


def _classify_claims(insns: List, start: int, end: int) -> List[Tuple[int, int, str]]:
    """Tìm branches/ret trong hàm để biết patch chỗ nào."""
    out: List[Tuple[int, int, str]] = []
    for ins in insns:
        if ins.address < start or ins.address >= end:
            continue
        m = ins.mnemonic
        if m.startswith("b.") or m in ("cbz", "cbnz", "tbz", "tbnz"):
            out.append((ins.address, ins.size, "cond"))
        elif m == "ret":
            out.append((ins.address, ins.size, "ret"))
    return out


def find_checks(path: str, keywords: Optional[Iterable[str]] = None,
                max_candidates: int = 30) -> Tuple[List[CheckCandidate], str]:
    """Quét 1 file Mach-O, trả về (candidates, log)."""
    kws = [k.strip().lower() for k in (keywords or DEFAULT_KEYWORDS) if k and k.strip()]
    machos = parse_macho(path)
    if not machos:
        return [], f"`{os.path.basename(path)}` không phải Mach-O."
    log_parts: List[str] = []
    results: List[CheckCandidate] = []

    for macho in machos:
        if macho.encrypted:
            log_parts.append(
                f"- `{os.path.basename(path)}` [{macho.arch_name}]: **binary còn mã hoá** "
                f"(LC_ENCRYPTION_INFO cryptid=1) → phải decrypt (dump từ thiết bị) trước khi patch."
            )
            continue
        if not HAS_CAPSTONE:
            log_parts.append("- Thiếu `capstone` → chỉ patch được bằng symbol name.")
            break
        md, insns = _disasm(macho)
        if not insns:
            log_parts.append(f"- [{macho.arch_name}] không disassemble được `__text`.")
            continue
        cstr = [s for s in macho.sections if s.name in ("__cstring", "__objc_methname",
                                                        "__objc_classname", "__oslogstring")]
        # 1) map string VA -> keyword
        str_hits: Dict[int, str] = {}
        for s in cstr:
            blob = macho.read_va(s.addr, s.size)
            for m in re.finditer(rb"[ -~]{4,160}\x00", blob):
                txt = m.group(0)[:-1].decode("ascii", "ignore")
                low = txt.lower()
                for kw in kws:
                    if kw in low:
                        str_hits[s.addr + m.start()] = txt
                        break
        if not str_hits:
            log_parts.append(f"- [{macho.arch_name}] không thấy string khớp keyword.")
            continue

        # 2) tìm instruction tham chiếu tới các string đó
        xrefs: List[Tuple[int, int, str, str]] = []
        pending: Dict[int, Tuple[int, int]] = {}   # reg -> (page_base, addr_instr)
        literal_pool: Dict[int, int] = {}
        for ins in insns:
            m, op = ins.mnemonic, ins.op_str
            if m in ("adrp", "adr"):
                parts = [p.strip() for p in op.split(",")]
                if len(parts) >= 2:
                    try:
                        page = int(parts[1].lstrip("#").replace("0x", ""), 16)
                    except Exception:
                        continue
                    reg = parts[0]
                    if m == "adr":
                        # adr đã là địa chỉ tuyệt đối
                        if page in str_hits:
                            xrefs.append((ins.address, page, str_hits[page], "adr"))
                    else:
                        pending[reg] = (page, ins.address)
            elif m in ("add", "adds") and "," in op:
                parts = [p.strip() for p in op.split(",")]
                if len(parts) >= 3 and parts[0] in pending and parts[2].startswith("#"):
                    page, xaddr = pending[parts[0]]
                    try:
                        va = page + int(parts[2].lstrip("#").replace("0x", ""), 16)
                    except Exception:
                        continue
                    if va in str_hits:
                        xrefs.append((ins.address, va, str_hits[va], "adrp+add"))
                    del pending[parts[0]]
            elif m in ("ldr", "ldur") and "[" in op:
                # literal pool: ldr x0, #imm  |  ldr x0, [pc, #imm]
                parts = [p.strip() for p in op.split(",")]
                if parts[0] in pending and len(parts) >= 2:
                    page, _ = pending[parts[0]]
                    try:
                        va = page + int(parts[1].lstrip("#"), 0)
                    except Exception:
                        continue
                    ptr = macho.read_va(va, 8)
                    if ptr:
                        target = struct.unpack("<Q", ptr)[0]
                        if target in str_hits:
                            xrefs.append((ins.address, target, str_hits[target], "literal-ptr"))
                    pending.pop(parts[0], None)
        # 3) điểm xref -> hàm
        seen_funcs = set()
        for xaddr, sva, stxt, how in xrefs:
            start, end, fname = _find_func_bounds(macho, xaddr, insns)
            key = (start, stxt[:20])
            if key in seen_funcs:
                continue
            seen_funcs.add(key)
            brs = _classify_claims(insns, start, end)
            kw = next((k for k in kws if k in stxt.lower()), "")
            cand = CheckCandidate(
                slice_index=macho.slice_index, arch=macho.arch_name, func_addr=start,
                func_name=fname, keyword=kw, hit_string=stxt, xref_addr=xaddr,
                branches=brs, notes=[how], func_end=end,
            )
            if end - start > 0x8000:
                cand.notes.append("hàm rất lớn — nên dùng force-branch thay vì force-return")
            results.append(cand)
            if len(results) >= max_candidates:
                break
        if len(results) >= max_candidates:
            break

    log_parts.append(
        f"- Tìm thấy **{len(results)}** điểm check tiềm năng."
        if results else "- Không tìm thấy điểm check nào (thử thêm keyword hoặc binary có pack/encrypt)."
    )
    return results, "\n".join(log_parts)


# --- patchers ---------------------------------------------------------------
def _return_payload(macho: ThinMachO, value: int) -> bytes:
    if macho.arch_bits == 64:
        if value in (1, -1):
            return ARM64_MOV_W0_1_RET
        return ARM64_MOV_W0_0_RET
    return THUMB_MOV_R0_1_BX_LR if value else THUMB_MOV_R0_0_BX_LR


def patch_func_return(macho: ThinMachO, func_addr: int, value: int = 1) -> Tuple[bool, str]:
    payload = _return_payload(macho, value)
    ok = macho.patch_va(func_addr, payload)
    return ok, (f"force-return {value} @0x{func_addr:x} ({len(payload)}B)" if ok
                else f"không patch được @0x{func_addr:x}")


def patch_force_branch(macho: ThinMachO, func_addr: int, func_end: int) -> Tuple[bool, str]:
    """Đổi branch điều kiện đầu tiên trong hàm thành `b` vô điều kiện (nhảy vào nhánh 'pass')."""
    if macho.cputype != CPU_TYPE_ARM64:
        return False, "force-branch chỉ hỗ trợ arm64/arm64e"
    if not HAS_CAPSTONE:
        return False, "thiếu capstone"
    md, insns = _disasm(macho)
    if not insns:
        return False, "không disassemble được"
    for ins in insns:
        if not (func_addr <= ins.address < func_end):
            continue
        if ins.mnemonic.startswith("b.") or ins.mnemonic in ("cbz", "cbnz", "tbz", "tbnz"):
            op = ins.op_str
            if "#" not in op:
                continue
            try:
                target = int(op.rsplit("#", 1)[1], 16 if "0x" in op else 0)
            except Exception:
                continue
            if not (func_addr <= target < func_end):
                continue
            imm = (target - ins.address) >> 2
            if not (-(1 << 25) <= imm < (1 << 25)):
                continue
            new = 0x14000000 | (imm & 0x03FFFFFF)
            if macho.patch_va(ins.address, struct.pack("<I", new)):
                return True, (f"`{ins.mnemonic}` @0x{ins.address:x} → `b 0x{target:x}` (luôn nhảy)")
        elif ins.mnemonic == "ret" and ins.address == func_addr:
            break
    return False, "không có branch điều kiện nào trong tầm hàm để ép"


def nop_range(macho: ThinMachO, start_va: int, length: int) -> int:
    """NOP một vùng (khử ptrace/sysctl check, anti-debug)."""
    if macho.cputype != CPU_TYPE_ARM64:
        return 0
    unit = 4
    n = length // unit
    payload = ARM64_NOP * n
    return n if macho.patch_va(start_va, payload) else 0


def replace_string(macho: ThinMachO, old: bytes, new: bytes) -> Tuple[int, int]:
    """Thay string cùng độ dài (an toàn offset). Trả về (số lần thay, độ dài blob mới)."""
    if len(old) != len(new) or not old:
        return 0, len(macho.data)
    n = macho.data.count(old)
    if n:
        macho.data = macho.data.replace(old, new)
    return n, len(macho.data)


def write_slices(path: str, slices: List[ThinMachO]) -> None:
    """Ghi lại nội dung các slice vào đúng offset gốc (giữ nguyên fat header)."""
    with open(path, "r+b") as fh:
        for s in slices:
            if s.file_offset == 0:
                fh.seek(0)
                fh.write(s.data)
            else:
                fh.seek(s.file_offset)
                fh.write(s.data)


# --- plist patcher ----------------------------------------------------------
DEFAULT_PLIST_KEYS = [
    "vip", "premium", "pro", "subscribed", "purchased", "license", "licensed",
    "unlocked", "trial", "expired", "ispaid", "active", "fullversion", "ads",
]


def patch_plist_bytes(raw: bytes, key_patterns: Optional[Iterable[str]] = None) -> Tuple[bytes, List[str]]:
    """Set bool/str 'yes' cho các key khớp pattern trong plist (Info.plist, NSUserDefaults plist...)."""
    pats = [p.lower() for p in (key_patterns or DEFAULT_PLIST_KEYS)]
    changes: List[str] = []
    try:
        obj = plistlib.loads(raw)
    except Exception:
        return raw, []

    def walk(node, path=""):
        if isinstance(node, dict):
            for k in list(node.keys()):
                v = node[k]
                low = str(k).lower()
                if any(p in low for p in pats):
                    if isinstance(v, bool):
                        if not v:
                            node[k] = True
                            changes.append(f"{path}{k}: False→True")
                    elif isinstance(v, (int, float)):
                        if v in (0, 0.0):
                            node[k] = 1
                            changes.append(f"{path}{k}: 0→1")
                    elif isinstance(v, str):
                        if v.strip().lower() in ("0", "false", "no", "none", "free", "expired", ""):
                            node[k] = "premium"
                            changes.append(f"{path}{k}: '{v}'→'premium'")
                walk(v, f"{path}{k}.")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}].")

    walk(obj)
    if not changes:
        return raw, []
    try:
        out = plistlib.dumps(obj, fmt=plistlib.FMT_BINARY if raw[6:8] != b"<?"
                             else plistlib.FMT_XML)
    except Exception:
        return raw, []
    return out, changes


# --- Lợi ích thêm: sinh Logos hook ------------------------------------------
def gen_logos_hooks(cands: List[CheckCandidate], filter_name: str = "com.nghiaxz.crack") -> str:
    lines: List[str] = []
    seen = set()
    for c in cands:
        nm = c.func_name.strip()
        if not nm or nm in seen or nm.startswith("sub_"):
            continue
        seen.add(nm)
        # ObjC method mangling: -[Class sel] / +[Class sel]
        m = re.match(r"^[-+]\[(\w+)\s+(\w+)", nm)
        if m:
            cls, sel = m.group(1), m.group(2)
            sig = "BOOL" if c.keyword not in ("int",) else "int"
            lines.append(
                f"%hook {cls}\n"
                f"- ({sig}){sel} {{\n    %log;\n    return TRUE;\n}}\n%end\n"
            )
        else:
            lines.append(
                f"// {nm} @0x{c.func_addr:x} — hook bằng Frida:\n"
                f"// Interceptor.replace(Module.findBaseAddress('{filter_name}')"
                f".add(0x{c.func_addr:x} - 0x100000000), "
                f"new NativeCallback(function() {{ return 1; }}, 'int', []));\n"
            )
    return "\n".join(lines) if lines else "// Không đủ dữ liệu tên hàm để sinh hook."


def gen_frida_script(cands: List[CheckCandidate], module_name: str = "App") -> str:
    rows = []
    for c in cands:
        rows.append(
            f"  try {{ "
            f"var a = base.add(0x{max(c.func_addr - 0x100000000, 0):x}); "
            f"Interceptor.replace(a, new NativeCallback(function() {{ return 1; }}, 'int', [])); "
            f"console.log('[+] hooked 0x{c.func_addr:x} {c.hit_string[:40]}'); }} "
            f"catch(e) {{ console.log('[-] 0x{c.func_addr:x} ' + e); }}"
        )
    body = "\n".join(rows)
    return (
        "// auto-gen bởi nghiaxz crack pipeline\n"
        f"var m = Process.findModuleByName('{module_name}') || Process.enumerateModules()[0];\n"
        "var base = m.base;\n"
        "setTimeout(function() {\n"
        f"{body}\n"
        "}, 2500);\n"
    )
