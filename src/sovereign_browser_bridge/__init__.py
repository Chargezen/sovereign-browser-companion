"""Chargezen Sovereign Browser Companion — Local Loopback & Native-Messaging Bridge."""

from .bridge_engine import (
    DEFAULT_ONNX_DIR,
    DEFAULT_SHADOW_AI_DOMAINS,
    NONCE_TTL_SECONDS,
    AuditReceipt,
    OriginAuthResult,
    PendingApprovalNonce,
    SovereignBrowserBridgeEngine,
    classify_sensitive_clipboard,
    detect_human_only_challenge,
    generate_bridge_token,
)
from .http_server import (
    SovereignBrowserBridgeServer,
    handle_native_message_frame,
    run_native_messaging_loop,
)
from .mdm import (
    build_chrome_native_host_manifest,
    build_intune_ninjaone_policy,
    build_jamf_mobileconfig_plist,
    build_powershell_policy_installer,
    write_mdm_bundle,
)

__all__ = [
    "AuditReceipt",
    "DEFAULT_ONNX_DIR",
    "DEFAULT_SHADOW_AI_DOMAINS",
    "NONCE_TTL_SECONDS",
    "OriginAuthResult",
    "PendingApprovalNonce",
    "SovereignBrowserBridgeEngine",
    "SovereignBrowserBridgeServer",
    "build_chrome_native_host_manifest",
    "build_intune_ninjaone_policy",
    "build_jamf_mobileconfig_plist",
    "build_powershell_policy_installer",
    "classify_sensitive_clipboard",
    "detect_human_only_challenge",
    "generate_bridge_token",
    "handle_native_message_frame",
    "run_native_messaging_loop",
    "write_mdm_bundle",
]
