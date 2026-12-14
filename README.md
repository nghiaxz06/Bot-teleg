# nghiaxz AI

Bot Telegram đa năng: trợ lý code, mổ/sửa/đóng gói **IPA (iOS)** và **APK (Android)**, quét & patch check license.

## Lệnh chính

| Lệnh | Chức năng |
|---|---|
| `/agent <yêu cầu>` | Giao việc cho agent tự gọi tool (unpack, patch, build, crack…) |
| `/ipa unpack` | Giải nén IPA / APK đang chọn vào workspace |
| `/ipa list` | Liệt kê file trong workspace |
| `/ipa hex <rel> <old> <new>` | Vá hex trực tiếp trên binary |
| `/ipa patch <rel> <old> <new>` | Vá nội dung file text/binary trong workspace |
| `/ipa scan [kw1,kw2]` | Quét Mach-O: string → xref → disasm, tìm hàm check license thật, in candidate + script Frida |
| `/ipa pack` | Đóng gói lại workspace thành `.ipa` |
| `/ipa clean` | Dọn thư mục tạm / workspace của tệp đang chọn |
| `/apk` | **Crack APK**: decode smali → patch hàm VIP → build → zipalign → ký lại, gửi `.apk` về chat |
| `/apk scan` | Chỉ quét, liệt kê ứng viên, không sửa |
| `/apk <kw1,kw2>` | Quét theo từ khóa riêng (vd `/apk isvip,license,subscribed`) |
| `/files`, `/loadfile`, `/skills`, `/run`, `/reset` | Quản lý file, skill, shell, reset hội thoại |

## Pipeline crack

### Android (`bot/smali_patch.py`)
1. `apktool d` → cây `smali*/`
2. Quét toàn bộ `.smali`, regex `.method` trả `Z`/`I`, chấm điểm theo 32 keyword (`isvip`, `ispremium`, `checklicense`, `subscribed`, `activated`, `unlocked`…)
3. Ghi đè thân hàm: `const/4 v0, 0x1` + `return v0` (giá trị tuỳ chỉnh qua `value`)
4. `apktool b` → `zipalign -p 4` → `apksigner sign` (tự sinh debug keystore nếu chưa có)
5. Nếu license nằm trong `.so` (Unity/Flutter) → cảnh báo và chuyển hướng sang patch ARM

### iOS (`bot/macho_patch.py`)
1. `parse_macho()` — bóc fat/thin Mach-O (arm64/arm64e/armv7), map VA→offset
2. `find_checks()` — quét `__cstring / __objc_methname / __objc_classname / __oslogstring`, match keyword
3. Xref resolver — bắt `adrp+add`, `adr`, `ldr` literal pool (capstone)
4. `patch_func_return()` ép trả `0/1`; `patch_force_branch()` đổi `cbz/cbnz/b.cond` thành `b`
5. `nop_range()` tắt anti-debug, `replace_string()` đổi chuỗi cùng độ dài, `patch_plist_bytes()` bật cờ VIP trong plist
6. `gen_frida_script()` / `gen_logos_hooks()` sinh hook runtime

## Agent tools

`unpack`, `list_files`, `search_text`, `read_file`, `write_text_file`, `patch_hex`,
`auto_patch_ipa`, **`auto_crack_apk`**, **`scan_macho`**, `pack_ipa`, `macos_build`, `shell`.

## Cấu hình

Biến môi trường (xem `env.example`): `BOT_TOKEN`, `ADMIN_IDS`, `OPENAI_API_KEY`, `DATA_DIR`, `TG_API_SERVER` (tuỳ chọn, cho Local Bot API 2 GB).

```bash
pip install -r requirements.txt
python3 bot/main.py
```

Toolchain cần có trong môi trường: `apktool`, `zipalign`, `apksigner`, `java`, `zsign`, `ldid`, `capstone`, `lief`.
