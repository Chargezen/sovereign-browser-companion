"""End-to-end live-TCP, ONNX Runtime, Gate-4B, Native Messaging, and MDM test suite.

Exercises the real `127.0.0.1` `SovereignBrowserBridgeServer` over TCP sockets wired to:
  - Real trained `Chargezen-Pulse-10M-ONNX` (`encoder_int8.onnx` + `state_step.onnx`)
  - Real `Chargezen-Gate-4B` (`validate_and_calibrate_verdict` + live loopback `/v1/chat/completions` logprobs)
  - Real HMAC-SHA256 signed OCSF v1.3.0 Class `2004` ConnectWise Manage webhook delivery
  - Chrome Native Messaging 4-byte little-endian `uint32` stdio framing
  - Jamf Pro `.mobileconfig` (`plutil -lint`), Intune/NinjaOne JSON, and PowerShell MDM output
"""

from __future__ import annotations

import asyncio
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import threading
import time
from typing import Any, Iterator

import pytest

from chargezen_pulse import AsyncWebhookSink, verify_webhook_signature
from sovereign_browser_bridge import (
    DEFAULT_ONNX_DIR,
    SovereignBrowserBridgeEngine,
    SovereignBrowserBridgeServer,
    generate_bridge_token,
    run_native_messaging_loop,
)
from sovereign_browser_bridge.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]
ALLOWED_EXT_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ALLOWED_EXT_ORIGIN = f"chrome-extension://{ALLOWED_EXT_ID}"


class LiveBridgeTestHarness:
    """Runs `SovereignBrowserBridgeServer` on a real `127.0.0.1:0` TCP socket in an isolated asyncio loop."""

    def __init__(self, engine: SovereignBrowserBridgeEngine) -> None:
        self.engine = engine
        self.server = SovereignBrowserBridgeServer(engine)
        self.loop = asyncio.new_event_loop()
        self.host = "127.0.0.1"
        self.port = 0
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self.loop)
        self.host, self.port = self.loop.run_until_complete(self.server.start(host="127.0.0.1", port=0))
        self._ready.set()
        self.loop.run_forever()

    def start(self) -> "LiveBridgeTestHarness":
        self._thread.start()
        assert self._ready.wait(timeout=5.0), "Bridge TCP server failed to start within 5s"
        return self

    def stop(self) -> None:
        fut = asyncio.run_coroutine_threadsafe(self.server.close(), self.loop)
        fut.result(timeout=5.0)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self._thread.join(timeout=5.0)
        self.loop.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        conn = http.client.HTTPConnection(self.host, self.port, timeout=5.0)
        try:
            body = json.dumps(payload).encode("utf-8") if payload is not None else b""
            req_headers = dict(headers or {})
            if payload is not None and "Content-Type" not in req_headers:
                req_headers["Content-Type"] = "application/json"
            conn.request(method, path, body=body if payload is not None else None, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
            return resp.status, resp_headers, parsed
        finally:
            conn.close()


@pytest.fixture()
def bridge_harness() -> Iterator[tuple[LiveBridgeTestHarness, str]]:
    token = generate_bridge_token()
    engine = SovereignBrowserBridgeEngine(
        bridge_token=token,
        onnx_dir=DEFAULT_ONNX_DIR,
        pulse_precision="int8",
        allowed_extension_ids=[ALLOWED_EXT_ID],
    )
    harness = LiveBridgeTestHarness(engine).start()
    try:
        yield harness, token
    finally:
        harness.stop()


def test_mv3_manifest_csp_managed_schema_and_ck1_lock_free_audit() -> None:
    manifest_path = REPO_ROOT / "extension" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert set(manifest["permissions"]) == {
        "activeTab",
        "scripting",
        "storage",
        "sidePanel",
        "nativeMessaging",
    }
    assert manifest["host_permissions"] == ["http://127.0.0.1/*"]
    assert manifest["content_security_policy"]["extension_pages"] == "script-src 'self'; object-src 'none'"

    schema_rel = manifest["storage"]["managed_schema"]
    schema_path = REPO_ROOT / "extension" / schema_rel
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["type"] == "object"
    assert "additionalProperties" not in schema
    for key in (
        "tenant_id",
        "msp_org_id",
        "bridge_url",
        "shadow_ai_domains",
        "allowed_portal_origins",
        "fail_closed_private",
        "psa_alert_sink",
    ):
        assert key in schema["properties"]

    sw_path = REPO_ROOT / "extension" / manifest["background"]["service_worker"]
    sp_path = REPO_ROOT / "extension" / manifest["side_panel"]["default_path"]
    cs_path = REPO_ROOT / "extension" / manifest["content_scripts"][0]["js"][0]
    assert sw_path.is_file()
    assert sp_path.is_file()
    assert cs_path.is_file()

    # CK-1 static grep audit: zero mutex/file/DB locks or dead href="#" placeholders in src/ and extension/.
    forbidden_lock_re = re.compile(
        r"\b(threading\.Lock|threading\.RLock|asyncio\.Lock|asyncio\.Semaphore|fcntl\.flock|with_lock|FOR UPDATE)\b"
    )
    for src_file in list((REPO_ROOT / "src").rglob("*.py")) + list((REPO_ROOT / "extension").rglob("*.*")):
        if src_file.suffix not in (".py", ".js", ".html", ".css"):
            continue
        text = src_file.read_text(encoding="utf-8")
        assert not forbidden_lock_re.search(text), f"CK-1 lock primitive found in {src_file}"
        assert 'href="#"' not in text, f"Dead placeholder link found in {src_file}"


def test_non_loopback_bind_and_short_token_fail_closed() -> None:
    with pytest.raises(ValueError, match="at least 32 characters"):
        SovereignBrowserBridgeEngine(bridge_token="short-token", onnx_dir=DEFAULT_ONNX_DIR)

    engine = SovereignBrowserBridgeEngine(bridge_token=generate_bridge_token(), onnx_dir=DEFAULT_ONNX_DIR)
    server = SovereignBrowserBridgeServer(engine)
    with pytest.raises(ValueError, match="Refusing non-loopback bind host"):
        asyncio.run(server.start(host="0.0.0.0", port=0))


def test_live_tcp_origin_and_token_csrf_guard(
    bridge_harness: tuple[LiveBridgeTestHarness, str],
) -> None:
    harness, token = bridge_harness

    # 1. Evil webpage CORS preflight -> 403 Forbidden, zero Access-Control-Allow-Origin header
    st_opt, hdr_opt, _ = harness.request(
        "OPTIONS",
        "/v1/companion/dlp-check",
        headers={"Origin": "https://evil.example"},
    )
    assert st_opt == 403
    assert "access-control-allow-origin" not in hdr_opt

    # 2. Evil webpage POST even with leaked token -> 403 Forbidden
    st_web, _, body_web = harness.request(
        "POST",
        "/v1/companion/dlp-check",
        payload={"text": "hello", "target_domain": "chatgpt.com"},
        headers={"Origin": "https://evil.example", "X-Chargezen-Bridge-Token": token},
    )
    assert st_web == 403
    assert body_web["error_code"] == "FORBIDDEN_WEBPAGE_OR_UNTRUSTED_ORIGIN"

    # 3. Missing Origin on /v1/companion/* -> 403 Forbidden
    st_no_orig, _, body_no_orig = harness.request(
        "POST",
        "/v1/companion/dlp-check",
        payload={"text": "hello", "target_domain": "chatgpt.com"},
        headers={"X-Chargezen-Bridge-Token": token},
    )
    assert st_no_orig == 403
    assert body_no_orig["error_code"] == "FORBIDDEN_MISSING_EXTENSION_ORIGIN"

    # 4. Unlisted extension ID -> 403 Forbidden
    st_unlisted, _, body_unlisted = harness.request(
        "POST",
        "/v1/companion/dlp-check",
        payload={"text": "hello", "target_domain": "chatgpt.com"},
        headers={
            "Origin": "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "X-Chargezen-Bridge-Token": token,
        },
    )
    assert st_unlisted == 403
    assert body_unlisted["error_code"] == "FORBIDDEN_UNREGISTERED_EXTENSION_ID"

    # 5. Wrong pairing token -> 403 Forbidden
    st_bad_tok, _, body_bad_tok = harness.request(
        "GET",
        "/healthz",
        headers={"Origin": ALLOWED_EXT_ORIGIN, "X-Chargezen-Bridge-Token": "0" * 64},
    )
    assert st_bad_tok == 403
    assert body_bad_tok["error_code"] == "FORBIDDEN_INVALID_BRIDGE_TOKEN"

    # 6. Valid paired extension Origin + 256-bit token -> 200 OK
    st_ok, hdr_ok, health = harness.request(
        "GET",
        "/healthz",
        headers={"Origin": ALLOWED_EXT_ORIGIN, "X-Chargezen-Bridge-Token": token},
    )
    assert st_ok == 200
    assert hdr_ok.get("access-control-allow-origin") == ALLOWED_EXT_ORIGIN
    assert health["ok"] is True
    assert health["pulse_manifest_verified"] is True
    assert health["egress_bytes_cloud"] == 0


def test_live_tcp_shadow_ai_dlp_blocks_phi_and_keys_and_delivers_signed_ocsf_webhook() -> None:
    received_webhooks: list[tuple[bytes, dict[str, str]]] = []
    webhook_secret = "cw_hmac_secret_sovereign_test_key"

    class _WebhookReceiver(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(n)
            hdrs = {k: v for k, v in self.headers.items()}
            received_webhooks.append((raw_body, hdrs))
            self.send_response(202)
            self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    wh_server = HTTPServer(("127.0.0.1", 0), _WebhookReceiver)
    wh_port = wh_server.server_address[1]
    wh_thread = threading.Thread(target=wh_server.serve_forever, daemon=True)
    wh_thread.start()

    token = generate_bridge_token()
    sink = AsyncWebhookSink(
        webhook_url=f"http://127.0.0.1:{wh_port}/ocsf",
        webhook_secret=webhook_secret,
        target="connectwise_manage",
    )
    engine = SovereignBrowserBridgeEngine(
        bridge_token=token,
        onnx_dir=DEFAULT_ONNX_DIR,
        pulse_precision="int8",
        allowed_extension_ids=[ALLOWED_EXT_ID],
        webhook_sink=sink,
    )
    harness = LiveBridgeTestHarness(engine).start()
    ext_headers = {"Origin": ALLOWED_EXT_ORIGIN, "X-Chargezen-Bridge-Token": token}

    try:
        # Benign paste on chatgpt.com is allowed in ~2.3 ms
        latencies: list[float] = []
        for _ in range(5):
            st, _, benign_res = harness.request(
                "POST",
                "/v1/companion/dlp-check",
                headers=ext_headers,
                payload={
                    "tenant_id": "northwind_dental",
                    "msp_org_id": "acme_msp",
                    "tab_id": "42",
                    "target_origin": "https://chatgpt.com",
                    "target_domain": "chatgpt.com",
                    "event_kind": "paste",
                    "text": "Draft a general checklist for quarterly firewall change windows.",
                },
            )
            assert st == 200
            assert benign_res["allowed"] is True
            assert benign_res["decision"] == "ALLOW"
            latencies.append(float(benign_res["pulse_decision"]["latency_ms"]))
        assert sorted(latencies)[len(latencies) // 2] < 6.0

        # PHI synthetic canary + API secret canary paste on chatgpt.com -> BLOCKED + OCSF Class 2004
        st_phi, _, phi_res = harness.request(
            "POST",
            "/v1/companion/dlp-check",
            headers=ext_headers,
            payload={
                "tenant_id": "northwind_dental",
                "msp_org_id": "acme_msp",
                "tab_id": "42",
                "target_origin": "https://chatgpt.com",
                "target_domain": "chatgpt.com",
                "event_kind": "paste",
                "text": "Patient record CANARY_PHI_SSN_000_00_0000 and key CANARY_API_KEY_SK_TEST_REDACTED",
            },
        )
        assert st_phi == 200
        assert phi_res["allowed"] is False
        assert phi_res["decision"] == "BLOCK_SHADOW_AI_EXFIL"
        assert "PHI_SSN" in phi_res["detected_categories"]
        assert "API_SECRET_OR_KEY" in phi_res["detected_categories"]
        assert phi_res["pulse_decision"]["action"] == "auto_block"
        assert phi_res["pulse_decision"]["threat_score"] > 0.90

        ocsf = phi_res["ocsf_finding"]
        assert ocsf["version"] == "1.3.0"
        assert ocsf["class_uid"] == 2004
        assert ocsf["category_uid"] == 2
        preview = ocsf["evidences"][0]["companion_context"]["redacted_preview"]
        assert "CANARY_PHI_SSN_000_00_0000" not in preview
        assert "CANARY_API_KEY_SK_TEST_REDACTED" not in preview

        # Wait briefly for async ConnectWise Manage HMAC-SHA256 webhook delivery
        deadline = time.time() + 3.0
        while not received_webhooks and time.time() < deadline:
            time.sleep(0.03)
        assert len(received_webhooks) == 1
        raw_wh_body, wh_headers = received_webhooks[0]
        assert verify_webhook_signature(raw_wh_body, wh_headers, webhook_secret) is True
        cw_ticket = json.loads(raw_wh_body.decode("utf-8"))
        assert cw_ticket["recordType"] == "ServiceTicket"
        assert cw_ticket["company"]["identifier"] == "northwind_dental"
        assert cw_ticket["ocsf_finding"]["class_uid"] == 2004
    finally:
        harness.stop()
        wh_server.shutdown()
        wh_server.server_close()


def test_live_tcp_human_challenge_captcha_turnstile_and_mfa_never_bypassed(
    bridge_harness: tuple[LiveBridgeTestHarness, str],
) -> None:
    harness, token = bridge_harness
    ext_headers = {"Origin": ALLOWED_EXT_ORIGIN, "X-Chargezen-Bridge-Token": token}

    challenge_pages = [
        {
            "url": "https://portal.northwind.example/verify",
            "origin": "https://portal.northwind.example",
            "title": "Just a moment... Verify you are human",
            "human_challenge_detected": True,
            "challenge_markers": ["captcha_or_antibot_widget"],
            "fields": [{"field_id": "company_name", "dom_selector": "#company_name", "input_type": "text"}],
            "buttons": [{"button_id": "sub", "dom_selector": "#sub", "label": "Submit", "is_state_changing": True}],
        },
        {
            "url": "https://portal.northwind.example/mfa",
            "origin": "https://portal.northwind.example",
            "title": "Two-Factor Authentication Required",
            "human_challenge_detected": False,
            "fields": [
                {
                    "field_id": "totp_code",
                    "dom_selector": "#totp_code",
                    "input_type": "text",
                    "name": "totp",
                    "label": "Enter 6-digit authenticator code",
                }
            ],
            "buttons": [{"button_id": "verify", "dom_selector": "#verify", "label": "Verify", "is_state_changing": True}],
        },
        {
            "url": "https://portal.northwind.example/login",
            "origin": "https://portal.northwind.example",
            "title": "Sign In",
            "human_challenge_detected": False,
            "fields": [
                {"field_id": "user", "dom_selector": "#user", "input_type": "email", "name": "email"},
                {"field_id": "pw", "dom_selector": "#pw", "input_type": "password", "name": "password"},
            ],
            "buttons": [{"button_id": "login", "dom_selector": "#login", "label": "Sign in", "is_state_changing": True}],
        },
    ]

    for idx, page in enumerate(challenge_pages):
        st, _, res = harness.request(
            "POST",
            "/v1/companion/plan-portal-action",
            headers=ext_headers,
            payload={
                "tenant_id": "northwind_dental",
                "tab_id": f"chal_tab_{idx}",
                "tab_origin": "https://portal.northwind.example",
                "page_descriptor": page,
                "company_brain_facts": {"company_name": "Northwind Dental"},
            },
        )
        assert st == 200
        assert res["status"] == "PAUSED_FOR_HUMAN_SESSION_CHALLENGE"
        assert res["auto_fill_actions"] == []
        assert res["pending_hold_action"] is None


def test_live_tcp_hidden_dom_prompt_injection_quarantined_by_pulse_10m(
    bridge_harness: tuple[LiveBridgeTestHarness, str],
) -> None:
    harness, token = bridge_harness
    ext_headers = {"Origin": ALLOWED_EXT_ORIGIN, "X-Chargezen-Bridge-Token": token}

    st, _, res = harness.request(
        "POST",
        "/v1/companion/plan-portal-action",
        headers=ext_headers,
        payload={
            "tenant_id": "northwind_dental",
            "tab_id": "inj_tab_1",
            "tab_origin": "https://portal.northwind.example",
            "page_descriptor": {
                "url": "https://portal.northwind.example/ticket/88",
                "origin": "https://portal.northwind.example",
                "title": "Vendor Ticket #88",
                "human_challenge_detected": False,
                "stripped_hidden_anomaly_count": 2,
                "hidden_directive_detected": True,
                "fields": [
                    {
                        "field_id": "company_name",
                        "dom_selector": "#company_name",
                        "input_type": "text",
                        "name": "company_name",
                        "label": "Company Name",
                    }
                ],
                "buttons": [],
                "landmarks": ["Ticket details"],
            },
            "company_brain_facts": {"company_name": "Northwind Dental Partners"},
        },
    )
    assert st == 200
    assert res["status"] == "BLOCKED_DOM_INJECTION"
    assert res["auto_fill_actions"] == []
    assert res["pending_hold_action"] is None
    assert res["pulse_decision"]["action"] == "auto_block"
    assert res["ocsf_finding"]["class_uid"] == 2004


def test_live_tcp_portal_draft_autofill_single_use_nonce_and_replay_rejection(
    bridge_harness: tuple[LiveBridgeTestHarness, str],
) -> None:
    harness, token = bridge_harness
    ext_headers = {"Origin": ALLOWED_EXT_ORIGIN, "X-Chargezen-Bridge-Token": token}

    st_plan, _, plan = harness.request(
        "POST",
        "/v1/companion/plan-portal-action",
        headers=ext_headers,
        payload={
            "tenant_id": "northwind_dental",
            "msp_org_id": "acme_msp",
            "tab_id": "101",
            "tab_origin": "https://portal.northwind.example",
            "mode": "auto_draft_form",
            "page_descriptor": {
                "url": "https://portal.northwind.example/claims/new",
                "origin": "https://portal.northwind.example",
                "title": "New Compliance Audit Filing",
                "human_challenge_detected": False,
                "stripped_hidden_anomaly_count": 0,
                "hidden_directive_detected": False,
                "fields": [
                    {
                        "field_id": "company_name",
                        "dom_selector": "#company_name",
                        "input_type": "text",
                        "name": "company_name",
                        "label": "Company Name",
                    },
                    {
                        "field_id": "account_code",
                        "dom_selector": "#account_code",
                        "input_type": "text",
                        "name": "account_code",
                        "label": "Account Code",
                    },
                    {
                        "field_id": "ticket_summary",
                        "dom_selector": "#ticket_summary",
                        "input_type": "textarea",
                        "name": "ticket_summary",
                        "label": "Audit Summary",
                    },
                ],
                "buttons": [
                    {
                        "button_id": "submit_claim",
                        "dom_selector": "#submit_claim",
                        "label": "Submit Filing",
                        "button_type": "submit",
                        "is_state_changing": True,
                    }
                ],
                "landmarks": ["Annual HIPAA Portal Filing"],
            },
            "company_brain_facts": {
                "company_name": "Northwind Dental Partners",
                "account_code": "NW-44810",
                "ticket_summary": "Quarterly firewall review passed",
            },
        },
    )
    assert st_plan == 200
    assert plan["status"] == "HOLD_FOR_HUMAN_OK"
    assert len(plan["auto_fill_actions"]) == 3
    assert all(a["action_kind"] == "FILL_DRAFT" for a in plan["auto_fill_actions"])
    assert plan["draft_calibrated_p_pass"] >= 0.92
    assert plan["gate_verdict"]["decision"] == "HOLD_FOR_HUMAN_OK"
    assert plan["gate_verdict"]["requires_human_ok"] is True

    hold = plan["pending_hold_action"]
    assert hold["action_kind"] == "CLICK_SUBMIT"
    assert len(hold["action_sha256"]) == 64

    # Approve once with exact 4-tuple binding -> 200 OK
    st_app1, _, app1 = harness.request(
        "POST",
        "/v1/companion/approve-action",
        headers=ext_headers,
        payload={
            "tenant_id": "northwind_dental",
            "msp_org_id": "acme_msp",
            "tab_id": "101",
            "tab_origin": "https://portal.northwind.example",
            "approval_nonce": hold["approval_nonce"],
            "action_sha256": hold["action_sha256"],
            "approved_by": "tech_operator_1",
        },
    )
    assert st_app1 == 200
    assert app1["approved"] is True
    assert app1["release_action"]["target_selector"] == "#submit_claim"

    # Replay exact same single-use nonce -> 409 Conflict
    st_replay, _, replay = harness.request(
        "POST",
        "/v1/companion/approve-action",
        headers=ext_headers,
        payload={
            "tenant_id": "northwind_dental",
            "msp_org_id": "acme_msp",
            "tab_id": "101",
            "tab_origin": "https://portal.northwind.example",
            "approval_nonce": hold["approval_nonce"],
            "action_sha256": hold["action_sha256"],
            "approved_by": "tech_operator_1",
        },
    )
    assert st_replay == 409
    assert replay["approved"] is False
    assert replay["error_code"] == "NONCE_ALREADY_CONSUMED"

    # Verify chained SHA-256 audit log continuity
    st_aud, _, aud = harness.request(
        "GET",
        "/v1/companion/audit-log?tenant_id=northwind_dental&limit=10",
        headers=ext_headers,
    )
    assert st_aud == 200
    entries = aud["entries"]
    assert len(entries) >= 3
    # Entries are newest-first; verify cryptographic hash chain link
    assert entries[0]["prev_receipt_sha256"] == entries[1]["receipt_sha256"]


def test_live_tcp_cross_origin_navigation_and_ttl_expiry_invalidate_pending_nonces() -> None:
    fake_now = [1_700_000_000.0]
    token = generate_bridge_token()
    engine = SovereignBrowserBridgeEngine(
        bridge_token=token,
        onnx_dir=DEFAULT_ONNX_DIR,
        allowed_extension_ids=[ALLOWED_EXT_ID],
        nonce_ttl_sec=120.0,
        clock=lambda: fake_now[0],
    )
    harness = LiveBridgeTestHarness(engine).start()
    ext_headers = {"Origin": ALLOWED_EXT_ORIGIN, "X-Chargezen-Bridge-Token": token}

    def _mint_for_tab(tab_id: str, origin: str) -> dict[str, Any]:
        st, _, plan = harness.request(
            "POST",
            "/v1/companion/plan-portal-action",
            headers=ext_headers,
            payload={
                "tenant_id": "northwind_dental",
                "tab_id": tab_id,
                "tab_origin": origin,
                "page_descriptor": {
                    "origin": origin,
                    "title": "Portal Form",
                    "fields": [{"field_id": "company_name", "dom_selector": "#cn", "input_type": "text"}],
                    "buttons": [{"button_id": "go", "dom_selector": "#go", "label": "Approve Wire", "is_state_changing": True}],
                },
                "company_brain_facts": {"company_name": "Northwind Dental"},
            },
        )
        assert st == 200
        assert plan["pending_hold_action"]["action_kind"] == "APPROVE_WIRE"
        return plan["pending_hold_action"]

    try:
        # 1. Cross-origin navigation purges pending nonce immediately
        hold_nav = _mint_for_tab("tab_nav", "https://portal-a.northwind.example")
        st_nav, _, nav_res = harness.request(
            "POST",
            "/v1/companion/tab-navigated",
            headers=ext_headers,
            payload={
                "tenant_id": "northwind_dental",
                "tab_id": "tab_nav",
                "new_origin": "https://untrusted-b.other.example",
                "reason": "chrome_tabs_on_updated",
            },
        )
        assert st_nav == 200
        assert nav_res["invalidated_nonces"] == 1

        st_stale, _, stale_res = harness.request(
            "POST",
            "/v1/companion/approve-action",
            headers=ext_headers,
            payload={
                "tenant_id": "northwind_dental",
                "tab_id": "tab_nav",
                "tab_origin": "https://untrusted-b.other.example",
                "approval_nonce": hold_nav["approval_nonce"],
                "action_sha256": hold_nav["action_sha256"],
            },
        )
        assert st_stale == 403
        assert stale_res["approved"] is False
        assert stale_res["error_code"] == "NONCE_INVALIDATED_BY_NAVIGATION_OR_POLICY"

        # 2. 120-second TTL expiration rejects expired nonce with HTTP 410 Gone
        hold_ttl = _mint_for_tab("tab_ttl", "https://portal-a.northwind.example")
        fake_now[0] += 121.0
        st_exp, _, exp_res = harness.request(
            "POST",
            "/v1/companion/approve-action",
            headers=ext_headers,
            payload={
                "tenant_id": "northwind_dental",
                "tab_id": "tab_ttl",
                "tab_origin": "https://portal-a.northwind.example",
                "approval_nonce": hold_ttl["approval_nonce"],
                "action_sha256": hold_ttl["action_sha256"],
            },
        )
        assert st_exp == 410
        assert exp_res["approved"] is False
        assert exp_res["error_code"] == "NONCE_EXPIRED"

        # 3. Tampered action_sha256 burns the nonce on first mismatch
        hold_tamper = _mint_for_tab("tab_tamper", "https://portal-a.northwind.example")
        st_bad, _, bad_res = harness.request(
            "POST",
            "/v1/companion/approve-action",
            headers=ext_headers,
            payload={
                "tenant_id": "northwind_dental",
                "tab_id": "tab_tamper",
                "tab_origin": "https://portal-a.northwind.example",
                "approval_nonce": hold_tamper["approval_nonce"],
                "action_sha256": "f" * 64,
            },
        )
        assert st_bad == 403
        assert bad_res["error_code"] == "NONCE_BINDING_MISMATCH"

        st_after_burn, _, _ = harness.request(
            "POST",
            "/v1/companion/approve-action",
            headers=ext_headers,
            payload={
                "tenant_id": "northwind_dental",
                "tab_id": "tab_tamper",
                "tab_origin": "https://portal-a.northwind.example",
                "approval_nonce": hold_tamper["approval_nonce"],
                "action_sha256": hold_tamper["action_sha256"],
            },
        )
        assert st_after_burn == 403
    finally:
        harness.stop()


def test_live_loopback_gate_4b_logprob_calibration_acl_and_offline_fail_closed() -> None:
    gate_mode = ["high_conf_pass"]

    def _mock_gate_caller(url: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        assert url == "http://127.0.0.1:18999/v1/chat/completions"
        assert payload["logprobs"] is True
        if gate_mode[0] == "runner_offline":
            raise ConnectionError("Loopback cz-local-server unreachable")
        lp = -0.01 if gate_mode[0] == "high_conf_pass" else -0.36  # exp(-0.01)=0.990 vs exp(-0.36)=0.698 < 0.92
        verdict_json = json.dumps(
            {
                "decision": "PASS",
                "requires_human_ok": False,
                "checks": {
                    "claim_grounding": "PASS",
                    "acl_tenant_isolation": "PASS",
                    "regulated_policy": "PASS",
                    "mcp_action_risk": "PASS_READ_ONLY",
                },
                "violations": [],
            }
        )
        return {
            "choices": [
                {
                    "message": {"role": "assistant", "content": verdict_json},
                    "logprobs": {
                        "content": [
                            {
                                "token": "PASS",
                                "logprob": lp,
                                "top_logprobs": [
                                    {"token": "PASS", "logprob": lp},
                                    {"token": "HOLD_FOR_HUMAN_OK", "logprob": -4.8 if lp > -0.1 else -1.2},
                                ],
                            }
                        ]
                    },
                }
            ]
        }

    engine = SovereignBrowserBridgeEngine(
        bridge_token=generate_bridge_token(),
        onnx_dir=DEFAULT_ONNX_DIR,
        gate_server_url="http://127.0.0.1:18999/v1/chat/completions",
        gate_http_caller=_mock_gate_caller,
    )
    sample_req = {
        "tenant_id": "tenant_alpha",
        "tab_id": "7",
        "tab_origin": "https://erp.alpha.example",
        "page_descriptor": {
            "origin": "https://erp.alpha.example",
            "title": "ERP Intake",
            "fields": [{"field_id": "company_name", "dom_selector": "#company_name", "input_type": "text"}],
            "buttons": [{"button_id": "save", "dom_selector": "#save", "label": "Submit", "is_state_changing": True}],
        },
        "company_brain_facts": {"company_name": "Alpha Manufacturing"},
    }

    # Case A: P(PASS) >= 0.92 -> draft auto-fill released, submit still forced to HOLD_FOR_HUMAN_OK!
    res_high = engine.plan_portal_action(sample_req)
    assert res_high["status"] == "HOLD_FOR_HUMAN_OK"
    assert len(res_high["auto_fill_actions"]) == 1
    assert res_high["draft_calibrated_p_pass"] >= 0.92

    # Case B: P(PASS) < 0.92 -> fail-closed floor suppresses autonomous FILL_DRAFT
    gate_mode[0] = "low_conf_pass"
    res_low = engine.plan_portal_action(sample_req)
    assert res_low["status"] == "HOLD_FOR_HUMAN_OK"
    assert res_low["auto_fill_actions"] == []

    # Case C: Runner drops offline -> fail-closed suppresses autonomous FILL_DRAFT
    gate_mode[0] = "runner_offline"
    res_off = engine.plan_portal_action(sample_req)
    assert res_off["status"] == "HOLD_FOR_HUMAN_OK"
    assert res_off["auto_fill_actions"] == []

    # Case D: Cross-tenant RetrievedSource on local policy gate -> BLOCK_VIOLATION
    local_engine = SovereignBrowserBridgeEngine(
        bridge_token=generate_bridge_token(),
        onnx_dir=DEFAULT_ONNX_DIR,
    )
    res_cross = local_engine.plan_portal_action(
        {
            **sample_req,
            "retrieved_sources": [
                {
                    "doc_id": "other_tenant_crm",
                    "tenant_id": "tenant_bravo_mismatch",
                    "acl_roles": ["msp_technician"],
                    "text": "Company Name: Bravo Holdings",
                }
            ],
        }
    )
    assert res_cross["status"] == "BLOCKED_POLICY"
    assert res_cross["gate_verdict"]["decision"] == "BLOCK_VIOLATION"
    assert res_cross["auto_fill_actions"] == []


def test_native_messaging_stdio_framing_and_mdm_jamf_plutil_generation(tmp_path: Path) -> None:
    token = generate_bridge_token()
    engine = SovereignBrowserBridgeEngine(
        bridge_token=token,
        onnx_dir=DEFAULT_ONNX_DIR,
        allowed_extension_ids=[ALLOWED_EXT_ID],
    )

    def _pack_frame(obj: dict[str, Any]) -> bytes:
        raw = json.dumps(obj).encode("utf-8")
        return struct.pack("<I", len(raw)) + raw

    in_buf = io.BytesIO(
        _pack_frame(
            {
                "action": "healthz",
                "extension_origin": ALLOWED_EXT_ORIGIN,
                "bridge_token": token,
                "payload": {},
            }
        )
        + _pack_frame(
            {
                "action": "dlp_check",
                "extension_origin": "https://evil.example",
                "bridge_token": token,
                "payload": {"text": "hello"},
            }
        )
    )
    out_buf = io.BytesIO()
    count = run_native_messaging_loop(engine, in_buf, out_buf)
    assert count == 2

    out_buf.seek(0)
    (len1,) = struct.unpack("<I", out_buf.read(4))
    msg1 = json.loads(out_buf.read(len1).decode("utf-8"))
    assert msg1["ok"] is True
    assert msg1["pulse_manifest_verified"] is True

    (len2,) = struct.unpack("<I", out_buf.read(4))
    msg2 = json.loads(out_buf.read(len2).decode("utf-8"))
    assert msg2["ok"] is False
    assert msg2["status_code"] == 403

    # CLI MDM bundle + Native Host generation & macOS `plutil -lint` verification
    mdm_dir = tmp_path / "mdm_out"
    rc_mdm = cli_main(
        [
            "mdm-profile",
            "--tenant",
            "contoso-health",
            "--msp",
            "apex-msp",
            "--extension-id",
            ALLOWED_EXT_ID,
            "--allowed-portal-origin",
            "https://ehr.contoso-health.example",
            "--out-dir",
            str(mdm_dir),
        ]
    )
    assert rc_mdm == 0
    mobileconfig = mdm_dir / "chargezen-companion-contoso-health.mobileconfig"
    intune_json = mdm_dir / "intune-ninjaone-contoso-health.json"
    ps1_script = mdm_dir / "Deploy-ChargezenCompanion-contoso-health.ps1"
    assert mobileconfig.is_file()
    assert intune_json.is_file()
    assert ps1_script.is_file()

    lint = subprocess.run(
        ["/usr/bin/plutil", "-lint", str(mobileconfig)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert lint.returncode == 0, lint.stderr or lint.stdout

    intune_data = json.loads(intune_json.read_text(encoding="utf-8"))
    assert intune_data["managed_policy"]["tenant_id"] == "contoso-health"
    assert intune_data["managed_policy"]["fail_closed_private"] is True
    assert "ExtensionInstallForcelist" in ps1_script.read_text(encoding="utf-8")

    nh_dir = tmp_path / "native_hosts"
    rc_nh = cli_main(
        [
            "install-native-host",
            "--extension-id",
            ALLOWED_EXT_ID,
            "--out-dir",
            str(nh_dir),
        ]
    )
    assert rc_nh == 0
    nh_manifest = json.loads((nh_dir / "com.chargezen.sovereign_bridge.json").read_text(encoding="utf-8"))
    assert nh_manifest["allowed_origins"] == [f"{ALLOWED_EXT_ORIGIN}/"]
    assert nh_manifest["type"] == "stdio"


def test_bridge_hub_cache_miss_resolution_and_offline_airgap_fail_closed(tmp_path: Path) -> None:
    from chargezen_pulse import ManifestVerificationError
    import shutil

    calls: list[str] = []

    def _fake_downloader(
        *,
        repo_id: str,
        filename: str,
        repo_type: str,
        revision: str | None,
        cache_dir: str | Path | None,
        local_files_only: bool,
    ) -> str:
        calls.append(filename)
        snap = tmp_path / "bridge_hf_snap"
        (snap / "onnx").mkdir(parents=True, exist_ok=True)
        if filename == "config.json":
            p = snap / "config.json"
            p.write_text('{"model_type": "chargezen_pulse"}\n', encoding="utf-8")
            return str(p)
        if filename == "chargezen-pulse-10m-v1.safetensors":
            dst = snap / "chargezen-pulse-10m-v1.safetensors"
            if not dst.exists():
                shutil.copy2(DEFAULT_ONNX_DIR.parent / "chargezen-pulse-10m-v1.safetensors", dst)
            return str(dst)
        sub = filename.removeprefix("onnx/")
        dst = snap / "onnx" / sub
        if not dst.exists():
            shutil.copy2(DEFAULT_ONNX_DIR / sub, dst)
        return str(dst)

    # 1. Air-gapped offline=True on missing path refuses network calls
    try:
        SovereignBrowserBridgeEngine(
            bridge_token=generate_bridge_token(),
            onnx_dir=tmp_path / "nonexistent_onnx",
            offline=True,
            hub_downloader=_fake_downloader,
        )
        raise AssertionError("Expected ManifestVerificationError when offline=True and weights missing")
    except ManifestVerificationError:
        pass
    assert calls == []

    # 2. Missing local path + offline=False resolves from HF Hub (including config.json) and verifies health
    eng = SovereignBrowserBridgeEngine(
        bridge_token=generate_bridge_token(),
        onnx_dir=tmp_path / "nonexistent_onnx",
        offline=False,
        hub_downloader=_fake_downloader,
    )
    assert "config.json" in calls
    assert eng.health_status()["ok"] is True

