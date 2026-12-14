"""
Client LLM tương thích OpenAI (/chat/completions), hỗ trợ:
  - streaming SSE (gộp cả text delta và tool_calls delta)
  - function/tool calling
  - vision (image_url dạng base64)
  - retry + backoff, timeout, lỗi HTTP rõ ràng
Chạy được với: OpenAI, DeepSeek, OpenRouter, Groq, Together, xAI, vLLM,
LM Studio, Ollama (http://localhost:11434/v1), Gemini (endpoint OpenAI-compat).
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
from dataclasses import dataclass, field
from typing import Any

import aiohttp

log = logging.getLogger("llm")


class LLMError(RuntimeError):
    """Lỗi có thông điệp đã làm sạch để trả về cho người dùng."""


@dataclass
class StreamResult:
    text: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    finish_reason: str = ""
    usage: dict[str, Any] = field(default_factory=dict)
    model: str = ""


def guess_mime(filename: str = "", data: bytes = b"") -> str:
    """Đoán MIME theo magic bytes trước, rồi mới tới phần mở rộng tên file."""
    if data:
        if data.startswith(b"\x89PNG\r\n\x1a\n"):
            return "image/png"
        if data.startswith(b"\xff\xd8\xff"):
            return "image/jpeg"
        if data[:6] in (b"GIF87a", b"GIF89a"):
            return "image/gif"
        if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            return "image/webp"
        if data.startswith(b"BM"):
            return "image/bmp"
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    return {
        "jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png",
        "webp": "image/webp", "gif": "image/gif", "bmp": "image/bmp",
    }.get(ext, "image/jpeg")


def image_part(data: bytes, filename: str = "") -> dict[str, Any]:
    b64 = base64.b64encode(data).decode()
    return {"type": "image_url",
            "image_url": {"url": f"data:{guess_mime(filename, data)};base64,{b64}"}}


def text_part(text: str) -> dict[str, Any]:
    return {"type": "text", "text": text}


class LLMClient:
    def __init__(self, base_url: str, api_key: str, timeout: int = 180,
                 proxy: str = "", max_retries: int = 3):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or "not-needed"
        self.timeout = aiohttp.ClientTimeout(total=timeout, sock_connect=30, sock_read=timeout)
        self.proxy = proxy or None
        self.max_retries = max_retries
        self._session: aiohttp.ClientSession | None = None

    async def session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=self.timeout,
                headers={"Authorization": f"Bearer {self.api_key}"},
            )
        return self._session

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    # ------------------------------------------------------------------ API
    async def models(self) -> list[str]:
        s = await self.session()
        try:
            async with s.get(f"{self.base_url}/models", proxy=self.proxy) as r:
                if r.status != 200:
                    raise LLMError(f"Không lấy được danh sách model (HTTP {r.status})")
                data = await r.json()
            return [m.get("id", "") for m in data.get("data", []) if m.get("id")]
        except aiohttp.ClientError as e:
            raise LLMError(f"Lỗi kết nối tới nhà cung cấp LLM: {e}") from e

    async def complete(self, messages: list[dict], model: str, temperature: float = 0.7,
                       max_tokens: int = 2048, tools: list[dict] | None = None,
                       stream: bool = True,
                       on_delta: Any = None) -> StreamResult:
        """
        Gọi chat/completions. Nếu stream=True, mỗi mảnh text sẽ được đẩy vào
        on_delta(chunk_text) (async hoặc sync) để bot sửa message theo thời gian thực.
        """
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": stream,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"
        if stream:
            payload["stream_options"] = {"include_usage": True}

        last_err = ""
        for attempt in range(1, self.max_retries + 1):
            try:
                if stream:
                    return await self._stream(payload, on_delta)
                return await self._plain(payload)
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                last_err = f"{type(e).__name__}: {e}"
                log.warning("LLM attempt %d/%d failed: %s", attempt, self.max_retries, last_err)
                if attempt < self.max_retries:
                    await asyncio.sleep(min(2 ** attempt, 8))
            except LLMError as e:
                msg = str(e)
                retryable = any(k in msg for k in ("429", "500", "502", "503", "504", "quá tải"))
                last_err = msg
                if retryable and attempt < self.max_retries:
                    await asyncio.sleep(min(2 ** attempt, 10))
                    continue
                raise
        raise LLMError(f"Không gọi được model sau {self.max_retries} lần thử. Lỗi cuối: {last_err}")

    # -------------------------------------------------------------- internals
    async def _post(self, payload: dict) -> Any:
        s = await self.session()
        return await s.post(f"{self.base_url}/chat/completions", json=payload, proxy=self.proxy)

    async def _plain(self, payload: dict) -> StreamResult:
        async with await self._post(payload) as r:
            raw = await r.text()
            if r.status != 200:
                raise LLMError(f"HTTP {r.status} từ nhà cung cấp: {self._short(raw)}")
            data = json.loads(raw)
        try:
            choice = data["choices"][0]
            msg = choice.get("message", {})
            return StreamResult(
                text=msg.get("content") or "",
                tool_calls=msg.get("tool_calls") or [],
                finish_reason=choice.get("finish_reason") or "",
                usage=data.get("usage") or {},
                model=data.get("model") or payload.get("model", ""),
            )
        except (KeyError, IndexError, TypeError) as e:
            raise LLMError(f"Phản hồi LLM sai định dạng: {e} | {self._short(raw)}") from e

    async def _stream(self, payload: dict, on_delta: Any) -> StreamResult:
        res = StreamResult(model=payload.get("model", ""))
        tc_acc: dict[int, dict[str, Any]] = {}

        async with await self._post(payload) as r:
            if r.status != 200:
                raw = await r.text()
                raise LLMError(f"HTTP {r.status} từ nhà cung cấp: {self._short(raw)}")

            buffer = ""
            async for chunk, _ in r.content.iter_chunks():
                buffer += chunk.decode("utf-8", errors="replace")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if not line or line.startswith(":"):
                        continue
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        continue
                    try:
                        obj = json.loads(data)
                    except json.JSONDecodeError:
                        continue

                    if obj.get("model"):
                        res.model = obj["model"]
                    if obj.get("usage"):
                        res.usage = obj["usage"]
                    for choice in obj.get("choices") or []:
                        delta = choice.get("delta") or {}
                        piece = delta.get("content")
                        if piece:
                            res.text += piece
                            if on_delta:
                                out = on_delta(piece)
                                if asyncio.iscoroutine(out):
                                    await out
                        for tc in delta.get("tool_calls") or []:
                            idx = tc.get("index", 0) or 0
                            slot = tc_acc.setdefault(
                                idx, {"id": "", "type": "function",
                                      "function": {"name": "", "arguments": ""}})
                            if tc.get("id"):
                                slot["id"] = tc["id"]
                            fn = tc.get("function") or {}
                            if fn.get("name"):
                                slot["function"]["name"] += fn["name"]
                            if fn.get("arguments"):
                                slot["function"]["arguments"] += fn["arguments"]
                        if choice.get("finish_reason"):
                            res.finish_reason = choice["finish_reason"]

        if tc_acc:
            res.tool_calls = [tc_acc[i] for i in sorted(tc_acc)]
            for tc in res.tool_calls:
                if not tc.get("id"):
                    tc["id"] = f"call_{abs(hash(tc['function']['name'])) % 10**8}"
        return res

    @staticmethod
    def _short(raw: str, n: int = 400) -> str:
        raw = (raw or "").strip().replace("\n", " ")
        try:
            obj = json.loads(raw)
            err = obj.get("error") or {}
            if isinstance(err, dict) and err.get("message"):
                return err["message"][:n]
        except (json.JSONDecodeError, AttributeError):
            pass
        return raw[:n]