import importlib
import os
import py_compile
import sqlite3
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _create_dummy_ipa(ipa_path: str) -> None:
    """Tạo file .ipa giả lập tối giản có Payload/Demo.app/Info.plist và binary mẫu."""
    with zipfile.ZipFile(ipa_path, "w", zipfile.ZIP_DEFLATED) as zf:
        plist_xml = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
            b'<plist version="1.0"><dict>'
            b"<key>CFBundleIdentifier</key><string>com.test.demoapp</string>"
            b"<key>CFBundleName</key><string>DemoApp</string>"
            b"<key>CFBundleExecutable</key><string>DemoApp</string>"
            b"</dict></plist>"
        )
        zf.writestr("Payload/DemoApp.app/Info.plist", plist_xml)
        zf.writestr("Payload/DemoApp.app/DemoApp", b"\xcf\xfa\xed\xfe" + b"group.com.test.shared\x00" + b"\x00" * 64)
        zf.writestr("Payload/DemoApp.app/Frameworks/HookMenu.dylib", b"\xcf\xfa\xed\xfe" + b"\x00" * 32)


def test_compile_and_imports() -> None:
    py_files = ["ipa_tools.py", "memory_tools.py", "coding_learner.py", "main.py"]
    for fn in py_files:
        fp = os.path.join(ROOT, fn)
        if not os.path.exists(fp):
            raise AssertionError(f"Thiếu file: {fn}")
        py_compile.compile(fp, doraise=True)

    importlib.import_module("ipa_tools")
    importlib.import_module("memory_tools")
    importlib.import_module("coding_learner")
    print("[PASS] Compile & import các module thành công.")


def test_memory_and_learner(tmp_dir: str) -> None:
    from coding_learner import CodingLearner
    from memory_tools import BotMemoryStore, extract_explicit_memory_phrases

    db_path = os.path.join(tmp_dir, "test_bot.db")
    mem = BotMemoryStore(db_path)
    learner = CodingLearner(db_path)

    uid = 999001
    ok, mem_id = mem.add_memory(uid, "Ưu tiên trả lời ngắn gọn, tập trung dylib và AppGroup", "manual")
    assert ok and mem_id > 0, "add_memory thất bại"

    phrases = extract_explicit_memory_phrases("Nhớ rằng file này cần kiểm tra entitlement")
    assert len(phrases) >= 1, "extract_explicit_memory_phrases không bắt được câu"
    for p in phrases:
        mem.add_memory(uid, p, "auto")

    mem.add_app_note(uid, "Demo.ipa", "Đã soi thấy HookMenu.dylib")
    items = mem.list_memories(uid, 10)
    assert len(items) >= 2, "list_memories thiếu dữ liệu"

    ctx = mem.build_memory_context(uid, "Demo.ipa")
    assert "TRÍ NHỚ RIÊNG" in ctx and "Demo.ipa" in ctx, "build_memory_context thiếu dữ liệu"

    code_sample = """
    from ipa_tools import inspect_ipa_structure
    def run_check():
        raise ImportError("cannot import name inspect_ipa_structure")
    """
    learned = learner.learn_from_turn(uid, code_sample, "Kiểm tra lại hàm trong ipa_tools.py")
    assert any(x.startswith("file:") for x in learned), "CodingLearner không bắt được tên file"
    assert any(x.startswith("pitfall:") for x in learned), "CodingLearner không bắt được lỗi"

    offline_msg = learner.build_offline_brain_reply(
        uid,
        "Lỗi ImportError khi chạy main.py",
        user_memories=items,
        app_notes=mem.get_app_notes(uid, "Demo.ipa"),
        recent_history=mem.get_history(uid, 5),
        ipa_context="**Báo cáo soi tệp:** `Demo.ipa`",
    )
    assert "Bộ não riêng" in offline_msg, "Offline brain reply thiếu header dự phòng"

    sqlite3.connect(db_path).close()
    print("[PASS] BotMemoryStore, CodingLearner và Offline Brain hoạt động đúng.")


def test_ipa_inspect() -> None:
    from ipa_tools import inspect_ipa_structure

    with tempfile.TemporaryDirectory(prefix="ipa_test_") as td:
        ipa_file = os.path.join(td, "Demo.ipa")
        _create_dummy_ipa(ipa_file)
        report = inspect_ipa_structure(ipa_file)
        assert "Demo.ipa" in report, "Thiếu tên file trong báo cáo"
        assert "com.test.demoapp" in report, "Thiếu Bundle ID trong báo cáo"
        assert "HookMenu.dylib" in report, "Thiếu danh sách .dylib trong báo cáo"
        assert "group.com.test.shared" in report, "Thiếu dấu hiệu AppGroup trong báo cáo"
        print("[PASS] inspect_ipa_structure soi đủ plist, dylib và AppGroup.")


def test_lief_macho_patch() -> None:
    try:
        import lief
    except ImportError:
        print("[SKIP] Chưa cài thư viện lief, bỏ qua test patch Mach-O LIEF.")
        return

    from ipa_tools import ARM64_RET_TRUE, patch_arm64_binary_with_lief

    with tempfile.TemporaryDirectory(prefix="lief_patch_") as td:
        bin_path = os.path.join(td, "sample_arm64")

        # Tạo Mach-O ARM64 hợp lệ bằng builder của LIEF nếu khả dụng
        if hasattr(lief.MachO, "Builder") and hasattr(lief.MachO, "Binary"):
            raw_bin = lief.MachO.Binary()
            if hasattr(raw_bin, "header") and hasattr(lief.MachO, "HEADER_CPU_TYPE"):
                raw_bin.header.cpu_type = lief.MachO.HEADER_CPU_TYPE.ARM64
            if hasattr(raw_bin, "header") and hasattr(lief.MachO, "Header.FILE_TYPE"):
                raw_bin.header.file_type = lief.MachO.Header.FILE_TYPE.EXECUTE
            if hasattr(raw_bin, "add_section") and hasattr(lief.MachO, "Section"):
                sec = lief.MachO.Section("__text", bytes([0x1F, 0x20, 0x03, 0xD5] * 8))
                raw_bin.add_section(sec)
            if hasattr(raw_bin, "add_exported_function"):
                sec_addr = raw_bin.sections[0].virtual_address if raw_bin.sections else 0x100000000
                raw_bin.add_exported_function(sec_addr, "_isVipUser")

            builder = lief.MachO.Builder(raw_bin)
            builder.build()
            with open(bin_path, "wb") as fh:
                fh.write(bytes(builder.get_build()))

            patched_count, details = patch_arm64_binary_with_lief(bin_path, keywords=["isvip"])
            assert patched_count >= 1, f"Kỳ vọng patch >= 1 hàm, nhận {patched_count} ({details})"

            reparsed = lief.parse(bin_path)
            assert reparsed is not None, "Không parse lại được binary sau patch"
            patched_bytes = list(reparsed.get_content_from_virtual_address(sec_addr, len(ARM64_RET_TRUE)))
            assert patched_bytes == ARM64_RET_TRUE, "Bytes tại địa chỉ hàm chưa được ghi đè đúng ARM64_RET_TRUE"
            print("[PASS] Patch binary Mach-O ARM64 bằng LIEF thành công và khớp bytes.")
        else:
            print("[SKIP] Phiên bản LIEF hiện tại không hỗ trợ MachO.Builder trực tiếp.")


def main() -> None:
    test_compile_and_imports()
    with tempfile.TemporaryDirectory(prefix="bot_selftest_") as td:
        test_memory_and_learner(td)
    test_ipa_inspect()
    test_lief_macho_patch()
    print("\nTẤT CẢ BÀI TỰ TEST ĐỀU ĐẠT.")


if __name__ == "__main__":
    main() 