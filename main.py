#!/usr/bin/env python3
"""
Điểm khởi chạy chính (entrypoint) cho Bot-teleg trên Railway / Docker / VPS.
Chuyển tiếp trực tiếp sang bot.main() trong kiến trúc tg_ai_bot đã nâng cấp.
"""
from __future__ import annotations

import os
import sys

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from bot import amain, main  # noqa: E402

__all__ = ["amain", "main"]

if __name__ == "__main__":
    main()
