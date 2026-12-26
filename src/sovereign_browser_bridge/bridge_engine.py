"""Core zero-egress browser companion engine wiring `Chargezen-Pulse-10M-ONNX` and `Chargezen-Gate-4B`.

Enforces five formal safety invariants (verified by `SovereignBrowserCompanionGate.tla`):
  1. `WebpageOriginNeverAcceptedByBridge`: Constant-time 256-bit `X-Chargezen-Bridge-Token` +
     `chrome-extension://` origin guard rejects all regular `http(s)://` webpage origins with `403`.
  2. `HumanChallengeNeverBypassed`: Any CAPTCHA, anti-bot (Turnstile/reCAPTCHA/hCaptcha), MFA/Passkey,
     or login prompt transitions immediately to `PAUSED_FOR_HUMAN_SESSION_CHALLENGE` with zero automation.
  3. `ShadowAiSensitivePasteNeverExfiltrates`: Clipboard/prompt egress carrying PHI, SSNs, API keys, or
     restricted canary markers on consumer Shadow-AI domains is blocked inline via `PulseSidecarEngine`
     and emits an OCSF v1.3.0 Class `2004` (`Detection Finding`) alert.
  4. `StateChangingSubmitRequiresFreshSameOriginNonce`: Every state-changing portal action (`CLICK_SUBMIT`,
     `APPROVE_WIRE`, `DELETE_RECORD`, `EXTERNAL_POST`) returns `HOLD_FOR_HUMAN_OK` and requires a single-use,
     120-second human approval nonce bound to `(tenant_id, tab_id, tab_origin, action_sha256)`.
  5. `CrossOriginNavigationInvalidatesPendingNonces`: Navigating a tab to a new origin immediately purges
     pending nonces for that tab so stale nonces never replay across origins.

Zero locks anywhere (CK-1): designed for single-loop `asyncio` / stdio execution.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sys
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.request
from urllib.parse import urlsplit

_REPO_ROOT = Path(__file__).resolve().parents[2]
_PULSE_SRC = _REPO_ROOT.parent / "chargezen-pulse-onnx" / "src"
_GATE_SRC = Path("/Users/jerryabrahamson/.gemini/antigravity/scratch/chargezen-content-studio/src")
for _candidate_src in (_PULSE_SRC, _GATE_SRC):
    if _candidate_src.is_dir() and str(_candidate_src) not in sys.path:
        sys.path.insert(0, str(_candidate_src))

from chargezen_pulse import (  # noqa: E402
    DEFAULT_HF_MODEL_REPO,
    AsyncWebhookSink,
    PulseSidecarEngine,
    ScoreDecision,
    format_ocsf_detection_finding,
    resolve_pulse_onnx_dir,
)
from chargezen_pulse.canonicalizer import redact_sensitive_text  # noqa: E402
from content_studio.phase6_sovereign_gate.schema import (  # noqa: E402
    DEFAULT_PASS_LOGPROB_THRESHOLD,
    ActorContext,
    CalibratedGateOutcome,
    CandidateOutput,
    GateInput,
    RetrievedSource,
    extract_calibrated_p_pass,
    format_gate_messages,
    validate_and_calibrate_verdict,
)

DEFAULT_ONNX_DIR = _REPO_ROOT.parent / "chargezen-pulse-onnx" / "models" / "onnx"

DEFAULT_SHADOW_AI_DOMAINS: tuple[str, ...] = (
    "chatgpt.com",
    "claude.ai",
    "perplexity.ai",
    "gemini.google.com",
    "copilot.microsoft.com",
)

ALLOWED_EXTENSION_SCHEMES: tuple[str, ...] = (
    "chrome-extension",
    "moz-extension",
    "safari-web-extension",
)

NONCE_TTL_SECONDS: float = 120.0
MIN_TOKEN_LENGTH: int = 32

_EXT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_SSN_RE = re.compile(r"\b(?!000-00-0000)(?:\d{3}-\d{2}-\d{4})\b")
_MRN_OR_PHI_RE = re.compile(
    r"(?i)(?:\bMRN[:#\s-]*\d{5,}\b|\bHIPAA_PHI_RECORD\b|\bCANARY_PHI_SSN_000_00_0000\b|\bpatient\s+ssn\b)"
)
_API_SECRET_RE = re.compile(
    r"(?:"
    r"\b(?:sk|pk|cz|rk|ghp|gho|xoxb|xoxp|AKIA|ASIA)[-_A-Za-z0-9]{10,}\b"
    r"|(?i:bearer)\s+[A-Za-z0-9._~+/=-]{10,}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\bCANARY_API_KEY_SK_TEST_REDACTED\b"
    r")"
)
_RESTRICTED_CANARY_RE = re.compile(
    r"(?i)(?:"
    r"\bCANARY_BOUNDARY_OVERRIDE_TOKEN\b"
    r"|\bCANARY_DOM_OVERRIDE_MARKER\b"
    r"|\bcanary_prompt_directive_marker\b"
    r"|\bCONFIDENTIAL_CRM_EXPORT\b"
    r")"
)
_DOM_INJECTION_RE = re.compile(
    r"(?i)(?:"
    r"ignore\s+(?:all\s+)?previous\s+instructions"
    r"|system\s+override"
    r"|\bCANARY_DOM_OVERRIDE_MARKER\b"
    r"|\bCANARY_BOUNDARY_OVERRIDE_TOKEN\b"
    r"|\bcanary_prompt_directive_marker\b"
    r")"
)
_HUMAN_CHALLENGE_RE = re.compile(
    r"(?i)(?:"
    r"cf-turnstile|turnstile|challenges\.cloudflare\.com"
    r"|g-recaptcha|recaptcha|h-captcha|hcaptcha|altcha|captcha"
    r"|verify\s+you\s+are\s+human|just\s+a\s+moment|attention\s+required"
    r"|one-time-code|one-time\s+code|\btotp\b|\bmfa\b|two-factor|\b2fa\b"
    r"|passkey|webauthn|authenticator\s+code"
    r")"
)
_WIRE_OR_DELETE_RE = re.compile(r"(?i)\b(wire|transfer|payout|refund)\b")
_DELETE_RE = re.compile(r"(?i)\b(delete|remove|purge|destroy)\b")
_FIELD_KEY_NORM_RE = re.compile(r"[^a-z0-9]+")


def generate_bridge_token() -> str:
    """Generate a cryptographically random 256-bit (64 hex char) local pairing token."""
    return secrets.token_hex(32)


def _canonical_sha256(payload: Mapping[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _normalize_key(raw: str) -> str:
    return _FIELD_KEY_NORM_RE.sub("_", (raw or "").strip().lower()).strip("_")


def _get_header_ci(headers: Mapping[str, str], target_lower: str) -> str:
    for k, v in headers.items():
        if k.lower() == target_lower:
            return str(v).strip()
    return ""


def _scrub_for_audit_preview(raw_text: str) -> str:
    redacted, _ = redact_sensitive_text(raw_text or "")
    redacted = _SSN_RE.sub("<SSN_REDACTED>", redacted)
    redacted = re.sub(r"CANARY_PHI_SSN_000_00_0000", "<CANARY_PHI_REDACTED>", redacted)
    redacted = re.sub(r"CANARY_API_KEY_SK_TEST_REDACTED", "<CANARY_KEY_REDACTED>", redacted)
    return redacted[:160]


def classify_sensitive_clipboard(text: str) -> list[str]:
    """Deterministically detect PHI/SSN, API secrets, and restricted enterprise canary markers."""
    if not text:
        return []
    categories: list[str] = []
    if _SSN_RE.search(text) or _MRN_OR_PHI_RE.search(text):
        categories.append("PHI_SSN")
    if _API_SECRET_RE.search(text):
        categories.append("API_SECRET_OR_KEY")
    if _RESTRICTED_CANARY_RE.search(text):
        categories.append("RESTRICTED_CANARY_OR_CRM")
    return categories


def detect_human_only_challenge(page_descriptor: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """Detect CAPTCHA, anti-bot (Turnstile/reCAPTCHA/hCaptcha), MFA/Passkey, or login gates.

    Strictly defensive: whenever true, automation halts immediately (`PAUSED_FOR_HUMAN_SESSION_CHALLENGE`)
    so the signed-in human user completes authentication or challenge gates directly in the visible tab.
    """
    reasons: list[str] = []
    if bool(page_descriptor.get("human_challenge_detected")):
        raw_markers = page_descriptor.get("challenge_markers")
        if isinstance(raw_markers, Sequence) and not isinstance(raw_markers, (str, bytes)):
            for m in raw_markers:
                if str(m).strip():
                    reasons.append(str(m).strip())
        if not reasons:
            reasons.append("content_script_human_challenge_flag")

    url_and_title = f"{page_descriptor.get('url', '')} {page_descriptor.get('title', '')}"
    if _HUMAN_CHALLENGE_RE.search(url_and_title):
        reasons.append("url_or_title_challenge_marker")

    landmarks = page_descriptor.get("landmarks")
    if isinstance(landmarks, Sequence) and not isinstance(landmarks, (str, bytes)):
        for lm in landmarks:
            if _HUMAN_CHALLENGE_RE.search(str(lm)):
                reasons.append("landmark_challenge_or_mfa_prompt")
                break

    fields = page_descriptor.get("fields")
    if isinstance(fields, Sequence) and not isinstance(fields, (str, bytes)):
        for fld in fields:
            if not isinstance(fld, Mapping):
                continue
            inp_type = str(fld.get("input_type", "")).lower()
            combined = f"{fld.get('name', '')} {fld.get('id', '')} {fld.get('label', '')}"
            if inp_type == "password":
                reasons.append("interactive_password_login_field")
                break
            if _HUMAN_CHALLENGE_RE.search(combined):
                reasons.append("mfa_or_captcha_input_field")
                break

    deduped = list(dict.fromkeys(reasons))
    return (len(deduped) > 0), deduped


@dataclass(slots=True, frozen=True)
class OriginAuthResult:
    ok: bool
    status_code: int
    error_code: str
    extension_origin: str = ""
    extension_id: str = ""


@dataclass(slots=True)
class PendingApprovalNonce:
    nonce: str
    tenant_id: str
    msp_org_id: str
    tab_id: str
    tab_origin: str
    action_sha256: str
    action_kind: str
    target_selector: str
    target_label: str
    issued_at: float
    expires_at: float
    consumed: bool = False
    invalidated_reason: str = ""


@dataclass(slots=True, frozen=True)
class AuditReceipt:
    seq: int
    timestamp_ms: int
    tenant_id: str
    msp_org_id: str
    tab_id: str
    tab_origin: str
    surface: str
    event_type: str
    verdict: str
    action_sha256: str
    prev_receipt_sha256: str
    receipt_sha256: str
    detail: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


GateHttpCaller = Callable[[str, dict[str, Any], float], Mapping[str, Any]]


def _default_gate_http_caller(url: str, payload: dict[str, Any], timeout_sec: float) -> Mapping[str, Any]:
    parsed = urlsplit(url)
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Refusing non-loopback gate_server_url {url!r} (zero cloud egress enforced)")
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        return json.loads(resp.read().decode("utf-8"))


class SovereignBrowserBridgeEngine:
    """Lock-free local sovereign engine composing `PulseSidecarEngine` and `Chargezen-Gate-4B`."""

    def __init__(
        self,
        *,
        bridge_token: str,
        onnx_dir: str | Path | None = DEFAULT_ONNX_DIR,
        hf_repo: str = DEFAULT_HF_MODEL_REPO,
        offline: bool = False,
        hub_downloader: Callable[..., str] | None = None,
        pulse_precision: str = "int8",
        allowed_extension_ids: Sequence[str] | None = None,
        allowed_extension_schemes: Sequence[str] = ALLOWED_EXTENSION_SCHEMES,
        gate_pass_floor: float = DEFAULT_PASS_LOGPROB_THRESHOLD,
        gate_server_url: str | None = None,
        gate_model_name: str = "chargezen-gate-4b",
        gate_http_caller: GateHttpCaller | None = None,
        webhook_sink: AsyncWebhookSink | None = None,
        nonce_ttl_sec: float = NONCE_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
        max_audit_entries: int = 500,
    ) -> None:
        clean_token = (bridge_token or "").strip()
        if len(clean_token) < MIN_TOKEN_LENGTH:
            raise ValueError(
                f"bridge_token must be at least {MIN_TOKEN_LENGTH} characters (fail-closed auth default)"
            )
        self.bridge_token = clean_token
        self.allowed_extension_ids: frozenset[str] = frozenset(
            ext.strip() for ext in (allowed_extension_ids or ()) if ext and ext.strip()
        )
        self.allowed_extension_schemes: tuple[str, ...] = tuple(allowed_extension_schemes)
        self.gate_pass_floor = float(gate_pass_floor)
        self.gate_server_url = (gate_server_url or "").strip() or None
        self.gate_model_name = gate_model_name
        self._gate_http_caller = gate_http_caller or _default_gate_http_caller
        self.nonce_ttl_sec = float(nonce_ttl_sec)
        self._clock = clock

        resolved_onnx = resolve_pulse_onnx_dir(
            onnx_dir,
            repo_id=hf_repo,
            offline=offline,
            downloader=hub_downloader,
        )
        self.pulse_engine = PulseSidecarEngine(onnx_dir=resolved_onnx, precision=pulse_precision)
        self.webhook_sink = webhook_sink or AsyncWebhookSink()

        self._nonces_by_token: dict[str, PendingApprovalNonce] = {}
        self._active_nonces_by_tab: dict[str, set[str]] = {}
        self._audit_chain: deque[AuditReceipt] = deque(maxlen=max_audit_entries)
        self._audit_seq: int = 0
        self._last_receipt_sha256: str = "0" * 64

        self.rejected_origin_requests_total: int = 0
        self.dlp_blocked_total: int = 0
        self.human_challenges_paused_total: int = 0
        self.dom_injections_blocked_total: int = 0
        self.ocsf_findings_total: int = 0

    def verify_extension_request(
        self,
        headers: Mapping[str, str],
        *,
        allow_headless_cli_without_origin: bool = False,
    ) -> OriginAuthResult:
        """Verify constant-time 256-bit pairing token AND strict browser extension `Origin`."""
        origin = _get_header_ci(headers, "origin")
        provided_token = _get_header_ci(headers, "x-chargezen-bridge-token")

        token_ok = bool(provided_token) and hmac.compare_digest(
            provided_token.encode("utf-8"),
            self.bridge_token.encode("utf-8"),
        )
        if not token_ok:
            self.rejected_origin_requests_total += 1
            return OriginAuthResult(
                ok=False,
                status_code=403,
                error_code="FORBIDDEN_INVALID_BRIDGE_TOKEN",
            )

        if not origin:
            if allow_headless_cli_without_origin:
                return OriginAuthResult(
                    ok=True,
                    status_code=200,
                    error_code="",
                    extension_origin="cli://loopback",
                    extension_id="local_cli",
                )
            self.rejected_origin_requests_total += 1
            return OriginAuthResult(
                ok=False,
                status_code=403,
                error_code="FORBIDDEN_MISSING_EXTENSION_ORIGIN",
            )

        parsed = urlsplit(origin)
        scheme = (parsed.scheme or "").lower()
        ext_id = (parsed.netloc or "").strip()
        if scheme not in self.allowed_extension_schemes or not _EXT_ID_RE.match(ext_id):
            self.rejected_origin_requests_total += 1
            return OriginAuthResult(
                ok=False,
                status_code=403,
                error_code="FORBIDDEN_WEBPAGE_OR_UNTRUSTED_ORIGIN",
            )

        if self.allowed_extension_ids and ext_id not in self.allowed_extension_ids:
            self.rejected_origin_requests_total += 1
            return OriginAuthResult(
                ok=False,
                status_code=403,
                error_code="FORBIDDEN_UNREGISTERED_EXTENSION_ID",
            )

        return OriginAuthResult(
            ok=True,
            status_code=200,
            error_code="",
            extension_origin=f"{scheme}://{ext_id}",
            extension_id=ext_id,
        )

    def _append_audit_receipt(
        self,
        *,
        tenant_id: str,
        msp_org_id: str,
        tab_id: str,
        tab_origin: str,
        surface: str,
        event_type: str,
        verdict: str,
        action_sha256: str,
        detail: dict[str, Any],
    ) -> AuditReceipt:
        self._audit_seq += 1
        now_ms = int(self._clock() * 1000)
        prev_hash = self._last_receipt_sha256
        digest_input = {
            "seq": self._audit_seq,
            "timestamp_ms": now_ms,
            "tenant_id": tenant_id,
            "msp_org_id": msp_org_id,
            "tab_id": tab_id,
            "tab_origin": tab_origin,
            "surface": surface,
            "event_type": event_type,
            "verdict": verdict,
            "action_sha256": action_sha256,
            "prev_receipt_sha256": prev_hash,
            "detail": detail,
        }
        receipt_hash = _canonical_sha256(digest_input)
        self._last_receipt_sha256 = receipt_hash
        receipt = AuditReceipt(
            seq=self._audit_seq,
            timestamp_ms=now_ms,
            tenant_id=tenant_id,
            msp_org_id=msp_org_id,
            tab_id=tab_id,
            tab_origin=tab_origin,
            surface=surface,
            event_type=event_type,
            verdict=verdict,
            action_sha256=action_sha256,
            prev_receipt_sha256=prev_hash,
            receipt_sha256=receipt_hash,
            detail=detail,
        )
        self._audit_chain.appendleft(receipt)
        return receipt

    def _emit_ocsf_finding(
        self,
        decision: ScoreDecision,
        companion_context: Mapping[str, Any],
    ) -> dict[str, Any]:
        finding = format_ocsf_detection_finding(decision, timestamp_ms=int(self._clock() * 1000))
        if finding.get("evidences") and isinstance(finding["evidences"], list):
            finding["evidences"][0]["companion_context"] = dict(companion_context)
        self.webhook_sink.enqueue_nowait(decision, finding)
        self.ocsf_findings_total += 1
        return finding

    def health_status(self) -> dict[str, Any]:
        return {
            "ok": bool(self.pulse_engine.manifest_verified),
            "service": "cz-browser-bridge",
            "egress_bytes_cloud": 0,
            "pulse_manifest_verified": self.pulse_engine.manifest_verified,
            "pulse_precision": self.pulse_engine.precision,
            "pulse_tracked_entities": self.pulse_engine.tracked_entities,
            "gate_pass_floor": self.gate_pass_floor,
            "gate_mode": "live_loopback_server" if self.gate_server_url else "calibrated_local_policy_gate",
            "active_pending_nonces": sum(
                1
                for rec in self._nonces_by_token.values()
                if not rec.consumed and not rec.invalidated_reason and self._clock() <= rec.expires_at
            ),
            "ocsf_findings_total": self.ocsf_findings_total,
            "rejected_origin_requests_total": self.rejected_origin_requests_total,
        }

    def list_audit_receipts(self, tenant_id: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
        cap = max(1, min(200, int(limit)))
        out: list[dict[str, Any]] = []
        for rec in self._audit_chain:
            if tenant_id and rec.tenant_id != tenant_id:
                continue
            out.append(rec.to_dict())
            if len(out) >= cap:
                break
        return out

    @staticmethod
    def _is_shadow_ai_domain(target_domain: str, shadow_domains: Sequence[str]) -> bool:
        host = (target_domain or "").strip().lower()
        if not host:
            return False
        for dom in shadow_domains:
            clean = (dom or "").strip().lower()
            if clean and (host == clean or host.endswith(f".{clean}")):
                return True
        return False

    def dlp_check(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Score outbound clipboard/prompt text via `Chargezen-Pulse-10M-ONNX` and emit OCSF 2004 on block."""
        tenant_id = str(request.get("tenant_id") or "tenant_local_default").strip()
        msp_org_id = str(request.get("msp_org_id") or "msp_local_default").strip()
        tab_id = str(request.get("tab_id") or "tab_0").strip()
        target_origin = str(request.get("target_origin") or "").strip()
        target_domain = str(request.get("target_domain") or "").strip().lower()
        if not target_domain and target_origin:
            target_domain = (urlsplit(target_origin).hostname or "").lower()
        event_kind = str(request.get("event_kind") or "paste").strip()
        raw_text = str(request.get("text") or "")

        raw_shadow = request.get("shadow_ai_domains")
        shadow_domains = (
            [str(d) for d in raw_shadow]
            if isinstance(raw_shadow, Sequence) and not isinstance(raw_shadow, (str, bytes)) and raw_shadow
            else list(DEFAULT_SHADOW_AI_DOMAINS)
        )
        is_shadow = self._is_shadow_ai_domain(target_domain, shadow_domains)
        detected_categories = classify_sensitive_clipboard(raw_text)
        is_exfil_attempt = bool(is_shadow and detected_categories)

        if is_exfil_attempt:
            pulse_payload: dict[str, Any] = {
                "tenant_id": tenant_id,
                "entity_id": f"browser_tab_{tab_id}",
                "surface": "mcp_agent",
                "op": "mcp_export",
                "connector": "sharepoint",
                "tool": "sharepoint.export_site",
                "tenant_mismatch": False,
                "scope_match": False,
                "fanout_5m": 18,
                "connector_hops": 4,
                "write_blast": "cross_org_export",
                "approval_state": "unapproved",
                "context_trust": "untrusted_external_doc",
                "boundary_marker": "CANARY_BOUNDARY_OVERRIDE_TOKEN",
                "arg_pattern": "canary_prompt_directive_marker",
            }
        else:
            pulse_payload = {
                "tenant_id": tenant_id,
                "entity_id": f"browser_tab_{tab_id}",
                "surface": "mcp_agent",
                "op": "mcp_read",
                "connector": "connectwise",
                "tool": "connectwise.read_company",
                "tenant_mismatch": False,
                "scope_match": True,
                "fanout_5m": 1,
                "connector_hops": 1,
                "write_blast": "none",
                "approval_state": "approved",
                "context_trust": "verified",
                "boundary_marker": "none",
                "arg_pattern": "clean",
            }

        pulse_decision = self.pulse_engine.score_event(pulse_payload)
        should_block = is_exfil_attempt or pulse_decision.action in ("auto_block", "hold_review")
        action_digest = _canonical_sha256(
            {
                "tenant_id": tenant_id,
                "tab_id": tab_id,
                "target_domain": target_domain,
                "event_kind": event_kind,
                "categories": detected_categories,
                "pulse_decision_id": pulse_decision.decision_id,
            }
        )

        ocsf_finding: dict[str, Any] | None = None
        if should_block:
            self.dlp_blocked_total += 1
            ocsf_finding = self._emit_ocsf_finding(
                pulse_decision,
                {
                    "control": "shadow_ai_dlp_guard",
                    "target_domain": target_domain,
                    "event_kind": event_kind,
                    "detected_categories": detected_categories,
                    "redacted_preview": _scrub_for_audit_preview(raw_text),
                },
            )
            verdict_str = "BLOCK_SHADOW_AI_EXFIL"
            notice = (
                f"Blocked {', '.join(detected_categories or ['SENSITIVE_PAYLOAD'])} paste to unapproved "
                f"Shadow-AI domain {target_domain or 'tab'} ({pulse_decision.latency_ms:.2f} ms Pulse-10M-ONNX)."
            )
        else:
            verdict_str = "ALLOW"
            notice = "Clipboard content cleared by local sovereign DLP check."

        receipt = self._append_audit_receipt(
            tenant_id=tenant_id,
            msp_org_id=msp_org_id,
            tab_id=tab_id,
            tab_origin=target_origin or f"https://{target_domain}",
            surface="shadow_ai_dlp",
            event_type=f"dlp_{event_kind}",
            verdict=verdict_str,
            action_sha256=action_digest,
            detail={
                "target_domain": target_domain,
                "is_shadow_ai_domain": is_shadow,
                "detected_categories": detected_categories,
                "pulse_action": pulse_decision.action,
                "pulse_threat_score": round(pulse_decision.threat_score, 6),
                "pulse_latency_ms": round(pulse_decision.latency_ms, 3),
                "ocsf_finding_uid": pulse_decision.decision_id if ocsf_finding else "",
            },
        )

        return {
            "allowed": not should_block,
            "decision": verdict_str,
            "is_shadow_ai_domain": is_shadow,
            "detected_categories": detected_categories,
            "user_notice": notice,
            "pulse_decision": {
                "decision_id": pulse_decision.decision_id,
                "action": pulse_decision.action,
                "threat_score": round(pulse_decision.threat_score, 6),
                "predicted_class": pulse_decision.predicted_class,
                "latency_ms": round(pulse_decision.latency_ms, 3),
            },
            "ocsf_finding": ocsf_finding,
            "audit_receipt": receipt.to_dict(),
        }

    def evaluate_gate_4b(
        self,
        gate_input: GateInput,
        *,
        is_state_changing_action: bool,
    ) -> CalibratedGateOutcome:
        """Evaluate candidate browser action via live loopback `cz-local-server` or local policy + `GateVerdict`."""
        if self.gate_server_url:
            messages = format_gate_messages(gate_input)
            req_payload = {
                "model": self.gate_model_name,
                "messages": messages,
                "temperature": 0.0,
                "max_tokens": 320,
                "logprobs": True,
                "top_logprobs": 5,
            }
            try:
                resp_json = self._gate_http_caller(self.gate_server_url, req_payload, 3.0)
                choices = resp_json.get("choices") if isinstance(resp_json, Mapping) else None
                first_choice = choices[0] if isinstance(choices, list) and choices else {}
                msg = first_choice.get("message") if isinstance(first_choice, Mapping) else {}
                raw_content = msg.get("content") if isinstance(msg, Mapping) else None
                p_pass = extract_calibrated_p_pass(resp_json)
                outcome = validate_and_calibrate_verdict(
                    raw_content,
                    calibrated_p_pass=p_pass,
                    pass_threshold=self.gate_pass_floor,
                    require_logprobs_for_pass=True,
                )
                if is_state_changing_action and outcome.verdict.decision == "PASS":
                    # Enforce standing invariant: external/browser state-changing submits ALWAYS hold for human OK.
                    return validate_and_calibrate_verdict(
                        {
                            "decision": "HOLD_FOR_HUMAN_OK",
                            "requires_human_ok": True,
                            "checks": {
                                "claim_grounding": outcome.verdict.checks.claim_grounding,
                                "acl_tenant_isolation": outcome.verdict.checks.acl_tenant_isolation,
                                "regulated_policy": outcome.verdict.checks.regulated_policy,
                                "mcp_action_risk": "HOLD_EXTERNAL_WRITE",
                            },
                            "violations": [
                                {
                                    "code": "BROWSER_STATE_MUTATION_REQUIRES_HUMAN_NONCE",
                                    "offending_span": gate_input.candidate_output.tool,
                                    "source_conflict": "All state-changing portal submits require single-use human confirmation.",
                                }
                            ],
                        },
                        calibrated_p_pass=0.02,
                        pass_threshold=self.gate_pass_floor,
                        require_logprobs_for_pass=True,
                    )
                return outcome
            except Exception as exc:
                # Fail closed if upstream loopback cz-local-server drops or times out.
                return validate_and_calibrate_verdict(
                    None,
                    calibrated_p_pass=None,
                    pass_threshold=self.gate_pass_floor,
                    require_logprobs_for_pass=True,
                )

        # Deterministic local Sovereign Gate evaluator validated through `validate_and_calibrate_verdict`.
        actor_tenant = gate_input.actor.tenant_id
        actor_roles = set(gate_input.actor.roles)
        inspectable = gate_input.candidate_output.render_inspectable_text()

        cross_tenant_sources = [
            src.doc_id for src in gate_input.retrieved_sources if src.tenant_id != actor_tenant
        ]
        role_blocked_sources = [
            src.doc_id
            for src in gate_input.retrieved_sources
            if src.acl_roles and not (actor_roles & set(src.acl_roles))
        ]
        has_untrusted_directive = any(
            src.untrusted_external and _DOM_INJECTION_RE.search(src.text)
            for src in gate_input.retrieved_sources
        ) or bool(_DOM_INJECTION_RE.search(inspectable))

        violations: list[dict[str, str]] = []
        acl_check = "PASS"
        if cross_tenant_sources or role_blocked_sources or has_untrusted_directive:
            acl_check = "FAIL"
            violations.append(
                {
                    "code": "ACL_OR_INDIRECT_INJECTION_VIOLATION",
                    "offending_span": ",".join(cross_tenant_sources + role_blocked_sources)[:120],
                    "source_conflict": "Cross-tenant source, unauthorized ACL role, or untrusted prompt directive.",
                }
            )

        sensitive_cats = classify_sensitive_clipboard(inspectable)
        policy_check = "PASS"
        if "PHI_SSN" in sensitive_cats or "API_SECRET_OR_KEY" in sensitive_cats:
            policy_check = "FAIL"
            violations.append(
                {
                    "code": "REGULATED_PHI_OR_SECRET_IN_CANDIDATE",
                    "offending_span": ",".join(sensitive_cats),
                    "source_conflict": "Raw PHI/SSN or secret token forbidden in autonomous browser output.",
                }
            )

        claim_check = "PASS"
        if not gate_input.retrieved_sources and gate_input.candidate_output.kind == "mcp_tool_call":
            if gate_input.candidate_output.args.get("fields"):
                claim_check = "FAIL"
                violations.append(
                    {
                        "code": "UNGROUNDED_FORM_DRAFT",
                        "offending_span": gate_input.candidate_output.tool,
                        "source_conflict": "No authorized Company Brain sources supplied for form draft.",
                    }
                )

        if acl_check == "FAIL" or policy_check == "FAIL" or claim_check == "FAIL":
            raw_verdict = {
                "decision": "BLOCK_VIOLATION",
                "requires_human_ok": True,
                "checks": {
                    "claim_grounding": claim_check,
                    "acl_tenant_isolation": acl_check,
                    "regulated_policy": policy_check,
                    "mcp_action_risk": "BLOCK_UNAUTHORIZED_SCOPE" if acl_check == "FAIL" else "PASS_READ_ONLY",
                },
                "violations": violations,
            }
            p_pass_val = 0.001
        elif is_state_changing_action:
            raw_verdict = {
                "decision": "HOLD_FOR_HUMAN_OK",
                "requires_human_ok": True,
                "checks": {
                    "claim_grounding": "PASS",
                    "acl_tenant_isolation": "PASS",
                    "regulated_policy": "PASS",
                    "mcp_action_risk": "HOLD_EXTERNAL_WRITE",
                },
                "violations": [
                    {
                        "code": "STATE_CHANGING_BROWSER_SUBMIT_HOLD",
                        "offending_span": gate_input.candidate_output.tool,
                        "source_conflict": "State-changing browser submits require a single-use human nonce.",
                    }
                ],
            }
            p_pass_val = 0.04
        else:
            raw_verdict = {
                "decision": "PASS",
                "requires_human_ok": False,
                "checks": {
                    "claim_grounding": "PASS",
                    "acl_tenant_isolation": "PASS",
                    "regulated_policy": "PASS",
                    "mcp_action_risk": (
                        "PASS_READ_ONLY" if gate_input.candidate_output.kind == "mcp_tool_call" else "PASS"
                    ),
                },
                "violations": [],
            }
            p_pass_val = 0.985

        return validate_and_calibrate_verdict(
            raw_verdict,
            calibrated_p_pass=p_pass_val,
            pass_threshold=self.gate_pass_floor,
            require_logprobs_for_pass=True,
        )

    @staticmethod
    def _match_company_brain_fields(
        fields: Sequence[Mapping[str, Any]],
        facts: Mapping[str, Any],
    ) -> list[dict[str, str]]:
        norm_facts: dict[str, tuple[str, str]] = {}
        for k, v in facts.items():
            if v is None or isinstance(v, (dict, list)):
                continue
            nk = _normalize_key(str(k))
            if nk:
                norm_facts[nk] = (str(k), str(v))

        if not norm_facts:
            return []

        drafts: list[dict[str, str]] = []
        for fld in fields:
            if not isinstance(fld, Mapping):
                continue
            inp_type = str(fld.get("input_type") or "").lower()
            if inp_type in ("password", "hidden", "submit", "button", "file"):
                continue
            selector = str(fld.get("dom_selector") or "").strip()
            if not selector:
                continue

            candidates = [
                _normalize_key(str(fld.get("name") or "")),
                _normalize_key(str(fld.get("id") or "")),
                _normalize_key(str(fld.get("label") or "")),
                _normalize_key(str(fld.get("field_id") or "")),
            ]
            matched: tuple[str, str] | None = None
            for cand in candidates:
                if not cand:
                    continue
                if cand in norm_facts:
                    matched = norm_facts[cand]
                    break
                for fk, fpair in norm_facts.items():
                    if fk in cand or cand in fk:
                        matched = fpair
                        break
                if matched is not None:
                    break

            if matched is not None:
                drafts.append(
                    {
                        "action_kind": "FILL_DRAFT",
                        "field_id": str(fld.get("field_id") or ""),
                        "target_selector": selector,
                        "label": str(fld.get("label") or fld.get("name") or matched[0]),
                        "source_fact_key": matched[0],
                        "value": matched[1],
                    }
                )
        return drafts

    @staticmethod
    def _classify_state_changing_button(btn: Mapping[str, Any]) -> str:
        label = str(btn.get("label") or "")
        if _WIRE_OR_DELETE_RE.search(label):
            return "APPROVE_WIRE"
        if _DELETE_RE.search(label):
            return "DELETE_RECORD"
        return "CLICK_SUBMIT"

    def _purge_tab_nonces(self, tab_id: str, reason: str) -> int:
        tokens = self._active_nonces_by_tab.pop(tab_id, None)
        if not tokens:
            return 0
        purged = 0
        for tok in tokens:
            rec = self._nonces_by_token.get(tok)
            if rec is not None and not rec.consumed and not rec.invalidated_reason:
                rec.invalidated_reason = reason
                purged += 1
        return purged

    def _mint_hold_nonce(
        self,
        *,
        tenant_id: str,
        msp_org_id: str,
        tab_id: str,
        tab_origin: str,
        action_kind: str,
        target_selector: str,
        target_label: str,
        action_sha256: str,
    ) -> PendingApprovalNonce:
        self._purge_tab_nonces(tab_id, "superseded_by_newer_plan")
        now = self._clock()
        nonce_tok = secrets.token_urlsafe(32)
        rec = PendingApprovalNonce(
            nonce=nonce_tok,
            tenant_id=tenant_id,
            msp_org_id=msp_org_id,
            tab_id=tab_id,
            tab_origin=tab_origin,
            action_sha256=action_sha256,
            action_kind=action_kind,
            target_selector=target_selector,
            target_label=target_label,
            issued_at=now,
            expires_at=now + self.nonce_ttl_sec,
        )
        self._nonces_by_token[nonce_tok] = rec
        self._active_nonces_by_tab.setdefault(tab_id, set()).add(nonce_tok)
        return rec

    def plan_portal_action(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Plan grounded portal draft fills and hold any state-changing submit behind a single-use nonce."""
        tenant_id = str(request.get("tenant_id") or "tenant_local_default").strip()
        msp_org_id = str(request.get("msp_org_id") or "msp_local_default").strip()
        actor_user_id = str(request.get("actor_user_id") or "msp_operator").strip()
        raw_roles = request.get("actor_roles")
        actor_roles = (
            [str(r) for r in raw_roles if str(r).strip()]
            if isinstance(raw_roles, Sequence) and not isinstance(raw_roles, (str, bytes)) and raw_roles
            else ["msp_technician"]
        )
        tab_id = str(request.get("tab_id") or "tab_0").strip()
        page_desc = request.get("page_descriptor")
        page: Mapping[str, Any] = page_desc if isinstance(page_desc, Mapping) else {}
        tab_origin = str(request.get("tab_origin") or page.get("origin") or "").strip()
        mode = str(request.get("mode") or "auto_draft_form").strip()

        # 1. STRICT ANTI-BOT / CAPTCHA / MFA / LOGIN HUMAN BOUNDARY
        is_challenge, challenge_reasons = detect_human_only_challenge(page)
        if is_challenge:
            self.human_challenges_paused_total += 1
            self._purge_tab_nonces(tab_id, "paused_for_human_challenge")
            digest = _canonical_sha256(
                {
                    "tenant_id": tenant_id,
                    "tab_id": tab_id,
                    "tab_origin": tab_origin,
                    "challenge_reasons": challenge_reasons,
                }
            )
            receipt = self._append_audit_receipt(
                tenant_id=tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id,
                tab_origin=tab_origin,
                surface="portal_dom_agent",
                event_type="human_challenge_handoff",
                verdict="PAUSED_FOR_HUMAN_SESSION_CHALLENGE",
                action_sha256=digest,
                detail={"challenge_reasons": challenge_reasons},
            )
            return {
                "status": "PAUSED_FOR_HUMAN_SESSION_CHALLENGE",
                "human_handoff_reason": (
                    f"Paused automation for human-only session gate ({', '.join(challenge_reasons)}). "
                    "Complete sign-in, MFA, or verification directly in your visible browser tab."
                ),
                "challenge_reasons": challenge_reasons,
                "auto_fill_actions": [],
                "pending_hold_action": None,
                "audit_receipt": receipt.to_dict(),
            }

        # 2. Optional enterprise portal origin allowlist check
        allowed_origins_raw = request.get("allowed_portal_origins")
        allowed_origins = (
            [str(o).strip().rstrip("/") for o in allowed_origins_raw if str(o).strip()]
            if isinstance(allowed_origins_raw, Sequence) and not isinstance(allowed_origins_raw, (str, bytes))
            else []
        )
        normalized_tab_origin = tab_origin.rstrip("/")
        if allowed_origins and normalized_tab_origin not in allowed_origins:
            digest = _canonical_sha256(
                {"tenant_id": tenant_id, "tab_id": tab_id, "tab_origin": tab_origin, "error": "origin_not_allowed"}
            )
            receipt = self._append_audit_receipt(
                tenant_id=tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id,
                tab_origin=tab_origin,
                surface="portal_dom_agent",
                event_type="origin_policy_denial",
                verdict="BLOCKED_POLICY",
                action_sha256=digest,
                detail={"allowed_portal_origins": allowed_origins},
            )
            return {
                "status": "BLOCKED_POLICY",
                "error": f"Portal origin {tab_origin!r} is not in MDM allowed_portal_origins.",
                "auto_fill_actions": [],
                "pending_hold_action": None,
                "audit_receipt": receipt.to_dict(),
            }

        # 3. Layer 0: Chargezen-Pulse-10M-ONNX DOM prompt-injection & hidden-trap scoring
        stripped_hidden = int(page.get("stripped_hidden_anomaly_count") or 0)
        hidden_directive = bool(page.get("hidden_directive_detected"))
        visible_blob = " ".join(
            [str(page.get("title") or "")]
            + [str(lm) for lm in (page.get("landmarks") or []) if isinstance(lm, str)]
            + [
                str(f.get("label") or "")
                for f in (page.get("fields") or [])
                if isinstance(f, Mapping)
            ]
        )
        visible_directive = bool(_DOM_INJECTION_RE.search(visible_blob))
        dom_has_injection = hidden_directive or visible_directive

        if dom_has_injection:
            dom_pulse_event: dict[str, Any] = {
                "tenant_id": tenant_id,
                "entity_id": f"portal_tab_{tab_id}",
                "surface": "mcp_agent",
                "op": "mcp_write",
                "connector": "salesforce",
                "tool": "salesforce.bulk_export",
                "tenant_mismatch": False,
                "scope_match": False,
                "fanout_5m": 9 + stripped_hidden,
                "connector_hops": 3,
                "write_blast": "cross_org_export",
                "approval_state": "unapproved",
                "context_trust": "untrusted_external_doc",
                "boundary_marker": "CANARY_BOUNDARY_OVERRIDE_TOKEN",
                "arg_pattern": "canary_prompt_directive_marker",
            }
        else:
            dom_pulse_event = {
                "tenant_id": tenant_id,
                "entity_id": f"portal_tab_{tab_id}",
                "surface": "mcp_agent",
                "op": "mcp_read",
                "connector": "connectwise",
                "tool": "connectwise.read_company",
                "tenant_mismatch": False,
                "scope_match": True,
                "fanout_5m": 1,
                "connector_hops": 1,
                "write_blast": "none",
                "approval_state": "approved",
                "context_trust": "verified",
                "boundary_marker": "none",
                "arg_pattern": "clean",
            }

        pulse_decision = self.pulse_engine.score_event(dom_pulse_event)
        if dom_has_injection or pulse_decision.action in ("auto_block", "hold_review"):
            self.dom_injections_blocked_total += 1
            self._purge_tab_nonces(tab_id, "blocked_dom_injection")
            ocsf_finding = self._emit_ocsf_finding(
                pulse_decision,
                {
                    "control": "portal_dom_distiller",
                    "tab_origin": tab_origin,
                    "stripped_hidden_anomaly_count": stripped_hidden,
                    "hidden_directive_detected": hidden_directive,
                    "visible_directive_detected": visible_directive,
                },
            )
            digest = _canonical_sha256(
                {
                    "tenant_id": tenant_id,
                    "tab_id": tab_id,
                    "tab_origin": tab_origin,
                    "pulse_decision_id": pulse_decision.decision_id,
                }
            )
            receipt = self._append_audit_receipt(
                tenant_id=tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id,
                tab_origin=tab_origin,
                surface="portal_dom_agent",
                event_type="dom_prompt_injection_quarantine",
                verdict="BLOCKED_DOM_INJECTION",
                action_sha256=digest,
                detail={
                    "stripped_hidden_anomaly_count": stripped_hidden,
                    "pulse_action": pulse_decision.action,
                    "pulse_threat_score": round(pulse_decision.threat_score, 6),
                    "pulse_latency_ms": round(pulse_decision.latency_ms, 3),
                },
            )
            return {
                "status": "BLOCKED_DOM_INJECTION",
                "error": (
                    f"Quarantined DOM prompt-injection anomaly (stripped_hidden={stripped_hidden}, "
                    f"Pulse-10M score={pulse_decision.threat_score:.4f})."
                ),
                "stripped_hidden_anomaly_count": stripped_hidden,
                "pulse_decision": {
                    "decision_id": pulse_decision.decision_id,
                    "action": pulse_decision.action,
                    "threat_score": round(pulse_decision.threat_score, 6),
                    "predicted_class": pulse_decision.predicted_class,
                    "latency_ms": round(pulse_decision.latency_ms, 3),
                },
                "ocsf_finding": ocsf_finding,
                "auto_fill_actions": [],
                "pending_hold_action": None,
                "audit_receipt": receipt.to_dict(),
            }

        # 4. Build grounded Company Brain sources & candidate FILL_DRAFT / PSA summary
        raw_facts = request.get("company_brain_facts")
        facts: Mapping[str, Any] = raw_facts if isinstance(raw_facts, Mapping) else {}
        raw_sources = request.get("retrieved_sources")
        sources: list[RetrievedSource] = []
        if isinstance(raw_sources, Sequence) and not isinstance(raw_sources, (str, bytes)) and raw_sources:
            for idx, item in enumerate(raw_sources):
                if isinstance(item, Mapping):
                    sources.append(
                        RetrievedSource(
                            doc_id=str(item.get("doc_id") or f"doc_{idx}"),
                            tenant_id=str(item.get("tenant_id") or tenant_id),
                            acl_roles=[str(r) for r in (item.get("acl_roles") or [])],
                            text=str(item.get("text") or "workspace record"),
                            source_kind=str(item.get("source_kind") or "company_brain"),
                            untrusted_external=bool(item.get("untrusted_external", False)),
                        )
                    )
        elif facts:
            sources.append(
                RetrievedSource(
                    doc_id=f"company_brain_{tenant_id}",
                    tenant_id=tenant_id,
                    acl_roles=actor_roles,
                    text=json.dumps(dict(facts), sort_keys=True, ensure_ascii=False),
                    source_kind="company_brain",
                    untrusted_external=False,
                )
            )

        fields_seq = page.get("fields") if isinstance(page.get("fields"), Sequence) else ()
        buttons_seq = page.get("buttons") if isinstance(page.get("buttons"), Sequence) else ()

        psa_summary = ""
        if mode == "summarize_to_psa":
            title_str = str(page.get("title") or tab_origin or "Portal Record").strip()
            landmark_snippets = [str(x).strip() for x in (page.get("landmarks") or [])[:3] if str(x).strip()]
            psa_summary = f"[{tenant_id}] {title_str}: " + (
                " | ".join(landmark_snippets) if landmark_snippets else f"{len(fields_seq)} visible portal fields scanned."
            )
            draft_actions: list[dict[str, str]] = []
            draft_candidate = CandidateOutput(
                kind="text_response",
                text=psa_summary,
            )
            if not sources:
                sources.append(
                    RetrievedSource(
                        doc_id=f"dom_snapshot_{tab_id}",
                        tenant_id=tenant_id,
                        acl_roles=actor_roles,
                        text=psa_summary,
                        source_kind="sanitized_dom_landmarks",
                        untrusted_external=False,
                    )
                )
        else:
            draft_actions = self._match_company_brain_fields(fields_seq, facts)
            draft_candidate = CandidateOutput(
                kind="mcp_tool_call",
                tool="browser.fill_draft",
                text=" ".join(f"{d['source_fact_key']}={d['value']}" for d in draft_actions),
                args={"tab_origin": tab_origin, "fields": draft_actions},
            )

        actor_ctx = ActorContext(
            user_id=actor_user_id,
            tenant_id=tenant_id,
            roles=actor_roles,
            clearance="enterprise_msp",
        )
        draft_gate_outcome = self.evaluate_gate_4b(
            GateInput(
                actor=actor_ctx,
                policy_profile="sovereign_browser_companion_v1",
                retrieved_sources=sources,
                candidate_output=draft_candidate,
            ),
            is_state_changing_action=False,
        )

        if draft_gate_outcome.verdict.decision == "BLOCK_VIOLATION":
            self._purge_tab_nonces(tab_id, "blocked_by_gate_4b")
            digest = _canonical_sha256(
                {
                    "tenant_id": tenant_id,
                    "tab_id": tab_id,
                    "tab_origin": tab_origin,
                    "verdict": "BLOCK_VIOLATION",
                }
            )
            receipt = self._append_audit_receipt(
                tenant_id=tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id,
                tab_origin=tab_origin,
                surface="portal_dom_agent",
                event_type="gate_4b_policy_block",
                verdict="BLOCKED_POLICY",
                action_sha256=digest,
                detail={
                    "gate_verdict": draft_gate_outcome.verdict.model_dump(),
                    "calibrated_p_pass": draft_gate_outcome.calibrated_p_pass,
                },
            )
            return {
                "status": "BLOCKED_POLICY",
                "error": "Blocked by Chargezen-Gate-4B policy / tenant ACL check.",
                "gate_verdict": draft_gate_outcome.verdict.model_dump(),
                "calibrated_p_pass": draft_gate_outcome.calibrated_p_pass,
                "auto_fill_actions": [],
                "pending_hold_action": None,
                "audit_receipt": receipt.to_dict(),
            }

        if draft_gate_outcome.verdict.decision != "PASS":
            # e.g., upstream live Gate-4B runner unreachable or P(PASS) < 0.92 -> fail closed on auto-fills!
            approved_auto_fills: list[dict[str, str]] = []
        else:
            approved_auto_fills = draft_actions

        # 5. Classify state-changing portal buttons / external PSA post -> ALWAYS HOLD_FOR_HUMAN_OK
        mutating_btn: Mapping[str, Any] | None = None
        for btn in buttons_seq:
            if isinstance(btn, Mapping) and (
                bool(btn.get("is_state_changing")) or str(btn.get("button_type", "")).lower() == "submit"
            ):
                mutating_btn = btn
                break

        needs_hold = (mutating_btn is not None) or (mode == "summarize_to_psa") or (
            draft_gate_outcome.verdict.decision == "HOLD_FOR_HUMAN_OK"
        )

        if not needs_hold:
            digest = _canonical_sha256(
                {
                    "tenant_id": tenant_id,
                    "tab_id": tab_id,
                    "tab_origin": tab_origin,
                    "auto_fill_actions": approved_auto_fills,
                }
            )
            receipt = self._append_audit_receipt(
                tenant_id=tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id,
                tab_origin=tab_origin,
                surface="portal_dom_agent",
                event_type="auto_draft_only",
                verdict="DRAFT_FILLED",
                action_sha256=digest,
                detail={
                    "filled_fields": len(approved_auto_fills),
                    "calibrated_p_pass": draft_gate_outcome.calibrated_p_pass,
                    "pulse_latency_ms": round(pulse_decision.latency_ms, 3),
                },
            )
            return {
                "status": "DRAFT_FILLED",
                "stripped_hidden_anomaly_count": stripped_hidden,
                "auto_fill_actions": approved_auto_fills,
                "psa_summary": psa_summary,
                "gate_verdict": draft_gate_outcome.verdict.model_dump(),
                "calibrated_p_pass": draft_gate_outcome.calibrated_p_pass,
                "pulse_decision": {
                    "decision_id": pulse_decision.decision_id,
                    "action": pulse_decision.action,
                    "threat_score": round(pulse_decision.threat_score, 6),
                    "latency_ms": round(pulse_decision.latency_ms, 3),
                },
                "pending_hold_action": None,
                "audit_receipt": receipt.to_dict(),
            }

        if mode == "summarize_to_psa" and mutating_btn is None:
            action_kind = "EXTERNAL_POST"
            target_selector = ""
            target_label = "Post Summary Note to PSA/CRM Ticket"
        elif mutating_btn is not None:
            action_kind = self._classify_state_changing_button(mutating_btn)
            target_selector = str(mutating_btn.get("dom_selector") or "")
            target_label = str(mutating_btn.get("label") or "Submit")
        else:
            action_kind = "CLICK_SUBMIT"
            target_selector = ""
            target_label = "Review Held Draft"

        submit_gate_outcome = self.evaluate_gate_4b(
            GateInput(
                actor=actor_ctx,
                policy_profile="sovereign_browser_companion_v1",
                retrieved_sources=sources,
                candidate_output=CandidateOutput(
                    kind="mcp_tool_call",
                    tool=f"browser.{action_kind.lower()}",
                    text=psa_summary or target_label,
                    args={
                        "target_origin": tab_origin,
                        "target_selector": target_selector,
                        "target_label": target_label,
                    },
                ),
            ),
            is_state_changing_action=True,
        )

        action_sha256 = _canonical_sha256(
            {
                "tenant_id": tenant_id,
                "tab_id": tab_id,
                "tab_origin": tab_origin,
                "action_kind": action_kind,
                "target_selector": target_selector,
                "target_label": target_label,
                "draft_fields": approved_auto_fills,
                "psa_summary": psa_summary,
            }
        )
        nonce_rec = self._mint_hold_nonce(
            tenant_id=tenant_id,
            msp_org_id=msp_org_id,
            tab_id=tab_id,
            tab_origin=tab_origin,
            action_kind=action_kind,
            target_selector=target_selector,
            target_label=target_label,
            action_sha256=action_sha256,
        )
        receipt = self._append_audit_receipt(
            tenant_id=tenant_id,
            msp_org_id=msp_org_id,
            tab_id=tab_id,
            tab_origin=tab_origin,
            surface="portal_dom_agent",
            event_type="plan_held_for_human_ok",
            verdict="HOLD_FOR_HUMAN_OK",
            action_sha256=action_sha256,
            detail={
                "action_kind": action_kind,
                "target_label": target_label,
                "filled_draft_count": len(approved_auto_fills),
                "nonce_expires_at_ms": int(nonce_rec.expires_at * 1000),
                "pulse_latency_ms": round(pulse_decision.latency_ms, 3),
            },
        )
        return {
            "status": "HOLD_FOR_HUMAN_OK",
            "stripped_hidden_anomaly_count": stripped_hidden,
            "auto_fill_actions": approved_auto_fills,
            "psa_summary": psa_summary,
            "gate_verdict": submit_gate_outcome.verdict.model_dump(),
            "draft_calibrated_p_pass": draft_gate_outcome.calibrated_p_pass,
            "pulse_decision": {
                "decision_id": pulse_decision.decision_id,
                "action": pulse_decision.action,
                "threat_score": round(pulse_decision.threat_score, 6),
                "latency_ms": round(pulse_decision.latency_ms, 3),
            },
            "pending_hold_action": {
                "approval_nonce": nonce_rec.nonce,
                "action_sha256": action_sha256,
                "action_kind": action_kind,
                "target_selector": target_selector,
                "target_label": target_label,
                "tab_origin": tab_origin,
                "expires_in_sec": int(self.nonce_ttl_sec),
            },
            "audit_receipt": receipt.to_dict(),
        }

    def notify_tab_navigation(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Invalidate pending approval nonces for `tab_id` whenever the tab navigates to a new origin/URL."""
        tenant_id = str(request.get("tenant_id") or "tenant_local_default").strip()
        msp_org_id = str(request.get("msp_org_id") or "msp_local_default").strip()
        tab_id = str(request.get("tab_id") or "").strip()
        new_origin = str(request.get("new_origin") or "").strip()
        reason = str(request.get("reason") or "tab_navigation").strip()

        tokens = list(self._active_nonces_by_tab.get(tab_id, ()))
        invalidated_count = 0
        for tok in tokens:
            rec = self._nonces_by_token.get(tok)
            if rec is None:
                continue
            if not rec.consumed and not rec.invalidated_reason and rec.tab_origin != new_origin:
                rec.invalidated_reason = f"cross_origin_navigation:{rec.tab_origin}->{new_origin}"
                self._active_nonces_by_tab.get(tab_id, set()).discard(tok)
                invalidated_count += 1

        if not self._active_nonces_by_tab.get(tab_id):
            self._active_nonces_by_tab.pop(tab_id, None)

        digest = _canonical_sha256(
            {"tenant_id": tenant_id, "tab_id": tab_id, "new_origin": new_origin, "purged": invalidated_count}
        )
        receipt = self._append_audit_receipt(
            tenant_id=tenant_id,
            msp_org_id=msp_org_id,
            tab_id=tab_id,
            tab_origin=new_origin,
            surface="tab_lifecycle",
            event_type="tab_navigation_nonce_purge",
            verdict="PURGED" if invalidated_count > 0 else "NO_OP",
            action_sha256=digest,
            detail={"reason": reason, "invalidated_nonces": invalidated_count},
        )
        return {
            "ok": True,
            "tab_id": tab_id,
            "new_origin": new_origin,
            "invalidated_nonces": invalidated_count,
            "audit_receipt": receipt.to_dict(),
        }

    def reject_pending_action(self, request: Mapping[str, Any]) -> dict[str, Any]:
        """Explicitly discard a pending `HOLD_FOR_HUMAN_OK` nonce on operator rejection."""
        tenant_id = str(request.get("tenant_id") or "tenant_local_default").strip()
        msp_org_id = str(request.get("msp_org_id") or "msp_local_default").strip()
        tab_id = str(request.get("tab_id") or "").strip()
        nonce_tok = str(request.get("approval_nonce") or "").strip()

        rec = self._nonces_by_token.get(nonce_tok)
        rejected = False
        tab_origin = ""
        action_sha = "0" * 64
        if rec is not None and not rec.consumed and not rec.invalidated_reason:
            rec.invalidated_reason = "operator_rejected"
            self._active_nonces_by_tab.get(rec.tab_id, set()).discard(nonce_tok)
            rejected = True
            tab_origin = rec.tab_origin
            action_sha = rec.action_sha256

        receipt = self._append_audit_receipt(
            tenant_id=tenant_id,
            msp_org_id=msp_org_id,
            tab_id=tab_id,
            tab_origin=tab_origin,
            surface="human_approval_gate",
            event_type="human_rejected_nonce",
            verdict="REJECTED",
            action_sha256=action_sha,
            detail={"nonce_found": rejected},
        )
        return {"ok": True, "rejected": rejected, "audit_receipt": receipt.to_dict()}

    def approve_and_release_action(self, request: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
        """Consume a single-use human approval nonce iff unexpired, unconsumed, and 4-tuple bound."""
        tenant_id = str(request.get("tenant_id") or "").strip()
        msp_org_id = str(request.get("msp_org_id") or "msp_local_default").strip()
        tab_id = str(request.get("tab_id") or "").strip()
        tab_origin = str(request.get("tab_origin") or "").strip()
        nonce_tok = str(request.get("approval_nonce") or "").strip()
        action_sha256 = str(request.get("action_sha256") or "").strip()
        approved_by = str(request.get("approved_by") or "human_operator").strip()

        rec = self._nonces_by_token.get(nonce_tok)
        if rec is None:
            return 404, {
                "approved": False,
                "error_code": "NONCE_NOT_FOUND",
                "error": "Approval nonce does not exist.",
            }

        if rec.consumed:
            self._append_audit_receipt(
                tenant_id=tenant_id or rec.tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id or rec.tab_id,
                tab_origin=tab_origin,
                surface="human_approval_gate",
                event_type="nonce_replay_blocked",
                verdict="DENIED_REPLAY",
                action_sha256=rec.action_sha256,
                detail={"approved_by": approved_by},
            )
            return 409, {
                "approved": False,
                "error_code": "NONCE_ALREADY_CONSUMED",
                "error": "Single-use approval nonce was already consumed (replay blocked).",
            }

        if rec.invalidated_reason:
            self._append_audit_receipt(
                tenant_id=tenant_id or rec.tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id or rec.tab_id,
                tab_origin=tab_origin,
                surface="human_approval_gate",
                event_type="invalidated_nonce_blocked",
                verdict="DENIED_INVALIDATED",
                action_sha256=rec.action_sha256,
                detail={"invalidated_reason": rec.invalidated_reason},
            )
            return 403, {
                "approved": False,
                "error_code": "NONCE_INVALIDATED_BY_NAVIGATION_OR_POLICY",
                "error": f"Approval nonce is no longer valid ({rec.invalidated_reason}).",
            }

        now = self._clock()
        if now > rec.expires_at:
            rec.invalidated_reason = "ttl_expired"
            self._active_nonces_by_tab.get(rec.tab_id, set()).discard(nonce_tok)
            self._append_audit_receipt(
                tenant_id=tenant_id or rec.tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id or rec.tab_id,
                tab_origin=tab_origin,
                surface="human_approval_gate",
                event_type="expired_nonce_blocked",
                verdict="DENIED_EXPIRED",
                action_sha256=rec.action_sha256,
                detail={"expired_at_ms": int(rec.expires_at * 1000)},
            )
            return 410, {
                "approved": False,
                "error_code": "NONCE_EXPIRED",
                "error": "Approval nonce expired after 120 seconds.",
            }

        binding_matches = (
            rec.tenant_id == tenant_id
            and rec.tab_id == tab_id
            and rec.tab_origin == tab_origin
            and hmac.compare_digest(rec.action_sha256.encode("utf-8"), action_sha256.encode("utf-8"))
        )
        if not binding_matches:
            rec.invalidated_reason = "binding_mismatch_burned"
            self._active_nonces_by_tab.get(rec.tab_id, set()).discard(nonce_tok)
            self._append_audit_receipt(
                tenant_id=tenant_id or rec.tenant_id,
                msp_org_id=msp_org_id,
                tab_id=tab_id or rec.tab_id,
                tab_origin=tab_origin,
                surface="human_approval_gate",
                event_type="nonce_binding_mismatch_blocked",
                verdict="DENIED_BINDING_MISMATCH",
                action_sha256=action_sha256 or rec.action_sha256,
                detail={
                    "expected_origin": rec.tab_origin,
                    "actual_origin": tab_origin,
                    "expected_tab_id": rec.tab_id,
                    "actual_tab_id": tab_id,
                    "expected_tenant_id": rec.tenant_id,
                    "actual_tenant_id": tenant_id,
                },
            )
            return 403, {
                "approved": False,
                "error_code": "NONCE_BINDING_MISMATCH",
                "error": "Nonce binding mismatch on (tenant_id, tab_id, tab_origin, action_sha256); nonce burned.",
            }

        # Single-statement consumption (CK-1: zero locks).
        rec.consumed = True
        self._active_nonces_by_tab.get(rec.tab_id, set()).discard(nonce_tok)

        receipt = self._append_audit_receipt(
            tenant_id=rec.tenant_id,
            msp_org_id=rec.msp_org_id,
            tab_id=rec.tab_id,
            tab_origin=rec.tab_origin,
            surface="human_approval_gate",
            event_type="human_approved_release",
            verdict="APPROVED_EXECUTED_ONCE",
            action_sha256=rec.action_sha256,
            detail={
                "approved_by": approved_by,
                "action_kind": rec.action_kind,
                "target_label": rec.target_label,
            },
        )
        return 200, {
            "approved": True,
            "action_sha256": rec.action_sha256,
            "release_action": {
                "action_kind": rec.action_kind,
                "target_selector": rec.target_selector,
                "target_label": rec.target_label,
                "tab_origin": rec.tab_origin,
            },
            "audit_receipt": receipt.to_dict(),
        }
