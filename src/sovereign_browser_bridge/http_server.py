"""Loopback-only `127.0.0.1` `asyncio` HTTP daemon and Chrome Native Messaging stdio bridge.

Zero locks anywhere (CK-1): runs all requests sequentially on one single-threaded event loop
(or single-threaded stdio stream in `--native-messaging` mode).
"""

from __future__ import annotations

import asyncio
from http import HTTPStatus
import ipaddress
import json
import struct
from typing import Any, BinaryIO, Mapping
from urllib.parse import parse_qs, urlsplit

from .bridge_engine import SovereignBrowserBridgeEngine

MAX_HTTP_BODY_BYTES = 524_288  # 512 KiB bounded payload
MAX_NATIVE_FRAME_BYTES = 1_048_576  # 1 MiB Chrome Native Messaging host->extension ceiling


def _assert_loopback_host(host: str) -> str:
    cleaned = (host or "").strip()
    if cleaned == "localhost":
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid bind host {host!r}; expected 127.0.0.1 or ::1") from exc
    if not addr.is_loopback:
        raise ValueError(
            f"Refusing non-loopback bind host {host!r}; cz-browser-bridge binds exclusively to 127.0.0.1 / ::1"
        )
    return str(addr)


class SovereignBrowserBridgeServer:
    """Single-loop lock-free `127.0.0.1` HTTP/1.1 daemon wrapping `SovereignBrowserBridgeEngine`."""

    def __init__(self, engine: SovereignBrowserBridgeEngine) -> None:
        self.engine = engine
        self._server: asyncio.AbstractServer | None = None
        self.bound_host: str = "127.0.0.1"
        self.bound_port: int = 0

    async def start(self, host: str = "127.0.0.1", port: int = 43119) -> tuple[str, int]:
        loopback_host = _assert_loopback_host(host)
        self.engine.webhook_sink.start()
        self._server = await asyncio.start_server(self._handle_client, host=loopback_host, port=int(port))
        sockets = self._server.sockets or []
        if sockets:
            sockname = sockets[0].getsockname()
            self.bound_host = str(sockname[0])
            self.bound_port = int(sockname[1])
            return self.bound_host, self.bound_port
        self.bound_host = loopback_host
        self.bound_port = int(port)
        return self.bound_host, self.bound_port

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        await self.engine.webhook_sink.stop()

    def handle_http_request(
        self,
        method: str,
        raw_target: str,
        headers: Mapping[str, str],
        body_bytes: bytes,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        parsed = urlsplit(raw_target)
        route = parsed.path
        upper_method = method.upper()

        # CORS preflight from chrome-extension:// is answered ONLY after strict origin check;
        # regular https:// webpage preflights receive 403 Forbidden with zero ACAO header.
        if upper_method == "OPTIONS":
            origin_hdr = ""
            for k, v in headers.items():
                if k.lower() == "origin":
                    origin_hdr = str(v).strip()
                    break
            origin_parsed = urlsplit(origin_hdr)
            if (origin_parsed.scheme or "").lower() in self.engine.allowed_extension_schemes and origin_parsed.netloc:
                if (
                    not self.engine.allowed_extension_ids
                    or origin_parsed.netloc in self.engine.allowed_extension_ids
                ):
                    return (
                        204,
                        {
                            "Access-Control-Allow-Origin": origin_hdr,
                            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
                            "Access-Control-Allow-Headers": "Content-Type, X-Chargezen-Bridge-Token",
                            "Vary": "Origin",
                        },
                        {},
                    )
            self.engine.rejected_origin_requests_total += 1
            return 403, {}, {"ok": False, "error": "FORBIDDEN_WEBPAGE_PREFLIGHT"}

        allow_cli = upper_method == "GET" and route == "/healthz"
        auth = self.engine.verify_extension_request(
            headers,
            allow_headless_cli_without_origin=allow_cli,
        )
        if not auth.ok:
            return (
                auth.status_code,
                {},
                {
                    "ok": False,
                    "error_code": auth.error_code,
                    "error": "Forbidden: cz-browser-bridge accepts only paired browser extension requests.",
                },
            )

        resp_headers: dict[str, str] = {"Vary": "Origin"}
        if auth.extension_origin.startswith(("chrome-extension://", "moz-extension://", "safari-web-extension://")):
            resp_headers["Access-Control-Allow-Origin"] = auth.extension_origin

        if upper_method == "GET" and route == "/healthz":
            return 200, resp_headers, self.engine.health_status()

        if upper_method == "GET" and route == "/v1/companion/audit-log":
            qs = parse_qs(parsed.query)
            tenant_id = (qs.get("tenant_id") or [""])[0].strip() or None
            raw_limit = (qs.get("limit") or ["25"])[0]
            try:
                limit = int(raw_limit)
            except ValueError:
                limit = 25
            return (
                200,
                resp_headers,
                {"ok": True, "entries": self.engine.list_audit_receipts(tenant_id=tenant_id, limit=limit)},
            )

        if upper_method != "POST":
            return 405, resp_headers, {"ok": False, "error": f"Method {upper_method} not allowed on {route}"}

        try:
            payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
        except Exception:
            return 400, resp_headers, {"ok": False, "error": "Malformed JSON request body"}
        if not isinstance(payload, Mapping):
            return 400, resp_headers, {"ok": False, "error": "JSON body must be an object"}

        if route == "/v1/companion/dlp-check":
            return 200, resp_headers, self.engine.dlp_check(payload)

        if route == "/v1/companion/plan-portal-action":
            return 200, resp_headers, self.engine.plan_portal_action(payload)

        if route == "/v1/companion/approve-action":
            code, out = self.engine.approve_and_release_action(payload)
            return code, resp_headers, out

        if route == "/v1/companion/reject-action":
            return 200, resp_headers, self.engine.reject_pending_action(payload)

        if route == "/v1/companion/tab-navigated":
            return 200, resp_headers, self.engine.notify_tab_navigation(payload)

        return 404, resp_headers, {"ok": False, "error": f"Unknown route {route!r}"}

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not req_line:
                return
            parts = req_line.decode("latin-1", errors="replace").strip().split(" ")
            if len(parts) < 2:
                await self._write_json(writer, 400, {}, {"ok": False, "error": "Malformed HTTP request line"})
                return
            method, target = parts[0], parts[1]

            headers: dict[str, str] = {}
            while True:
                hline = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                decoded = hline.decode("latin-1", errors="replace").strip()
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    headers[k.strip()] = v.strip()
                if len(headers) > 64:
                    await self._write_json(writer, 431, {}, {"ok": False, "error": "Too many HTTP headers"})
                    return

            content_len = 0
            for k, v in headers.items():
                if k.lower() == "content-length":
                    try:
                        content_len = int(v)
                    except ValueError:
                        await self._write_json(writer, 400, {}, {"ok": False, "error": "Invalid Content-Length"})
                        return
                    break

            if content_len < 0 or content_len > MAX_HTTP_BODY_BYTES:
                await self._write_json(writer, 413, {}, {"ok": False, "error": "Request body exceeds 512 KiB limit"})
                return

            body_bytes = await asyncio.wait_for(reader.readexactly(content_len), timeout=5.0) if content_len else b""
            status_code, extra_headers, resp_obj = self.handle_http_request(method, target, headers, body_bytes)
            await self._write_json(writer, status_code, extra_headers, resp_obj)
        except asyncio.TimeoutError:
            await self._write_json(writer, 408, {}, {"ok": False, "error": "Request timed out"})
        except Exception:
            await self._write_json(writer, 500, {}, {"ok": False, "error": "Internal bridge server error"})
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    @staticmethod
    async def _write_json(
        writer: asyncio.StreamWriter,
        status_code: int,
        extra_headers: Mapping[str, str],
        payload: Mapping[str, Any],
    ) -> None:
        try:
            phrase = HTTPStatus(status_code).phrase
        except ValueError:
            phrase = "Response"
        body = b"" if status_code == 204 else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        lines = [
            f"HTTP/1.1 {status_code} {phrase}",
            "Content-Type: application/json; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Connection: close",
        ]
        for hk, hv in extra_headers.items():
            lines.append(f"{hk}: {hv}")
        header_blob = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        writer.write(header_blob + body)
        await writer.drain()


def handle_native_message_frame(
    engine: SovereignBrowserBridgeEngine,
    message: Mapping[str, Any],
) -> dict[str, Any]:
    """Dispatch a single Chrome Native Messaging JSON envelope against `SovereignBrowserBridgeEngine`."""
    ext_origin = str(message.get("extension_origin") or "")
    token = str(message.get("bridge_token") or "")
    auth = engine.verify_extension_request(
        {"Origin": ext_origin, "X-Chargezen-Bridge-Token": token},
        allow_headless_cli_without_origin=False,
    )
    if not auth.ok:
        return {"ok": False, "status_code": auth.status_code, "error_code": auth.error_code}

    action = str(message.get("action") or "").strip()
    payload = message.get("payload")
    body: Mapping[str, Any] = payload if isinstance(payload, Mapping) else {}

    if action == "healthz":
        return {"ok": True, **engine.health_status()}
    if action == "dlp_check":
        return {"ok": True, **engine.dlp_check(body)}
    if action == "plan_portal_action":
        return {"ok": True, **engine.plan_portal_action(body)}
    if action == "approve_action":
        code, res = engine.approve_and_release_action(body)
        return {"ok": code == 200, "status_code": code, **res}
    if action == "reject_action":
        return {"ok": True, **engine.reject_pending_action(body)}
    if action == "tab_navigated":
        return {"ok": True, **engine.notify_tab_navigation(body)}
    if action == "audit_log":
        tenant = str(body.get("tenant_id") or "").strip() or None
        return {"ok": True, "entries": engine.list_audit_receipts(tenant_id=tenant)}
    return {"ok": False, "status_code": 404, "error": f"Unknown native messaging action {action!r}"}


def run_native_messaging_loop(
    engine: SovereignBrowserBridgeEngine,
    stdin: BinaryIO,
    stdout: BinaryIO,
) -> int:
    """Process 4-byte little-endian `uint32` length-prefixed JSON messages on stdio until EOF."""
    processed = 0
    while True:
        header = stdin.read(4)
        if not header:
            break
        if len(header) < 4:
            break
        (frame_len,) = struct.unpack("<I", header)
        if frame_len <= 0 or frame_len > MAX_NATIVE_FRAME_BYTES:
            err_bytes = json.dumps({"ok": False, "error": "Invalid native frame length"}).encode("utf-8")
            stdout.write(struct.pack("<I", len(err_bytes)) + err_bytes)
            stdout.flush()
            break
        raw_frame = stdin.read(frame_len)
        if len(raw_frame) < frame_len:
            break
        try:
            decoded = json.loads(raw_frame.decode("utf-8"))
            if not isinstance(decoded, Mapping):
                resp = {"ok": False, "error": "Native message must be a JSON object"}
            else:
                resp = handle_native_message_frame(engine, decoded)
        except Exception:
            resp = {"ok": False, "error": "Malformed UTF-8 JSON in native message"}
        resp_bytes = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        stdout.write(struct.pack("<I", len(resp_bytes)) + resp_bytes)
        stdout.flush()
        processed += 1
    return processed
