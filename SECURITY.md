# Security Policy & Boundaries (`sovereign-browser-companion`)

Enterprise and MSP browser extensions often expand the workstation attack surface when they forward clipboard contents or DOM trees to external clouds. How does `sovereign-browser-companion` bound what runs locally, and where do its guarantees stop?

`sovereign-browser-companion` enforces zero external telemetry egress from the Manifest V3 extension and gates every Shadow-AI paste and side-panel DOM action locally through `cz-browser-bridge`, while relying on OS user isolation and MDM `ExtensionInstallForcelist` controls to prevent local tampering.

## Enforced Guarantees

1. **Zero External Extension Egress:** The Manifest V3 service worker (`extension/background/service_worker.js`) communicates only with `http://127.0.0.1:48721` (configurable managed `bridgeUrl`) or Chrome Native Messaging (`com.chargezen.sovereign_bridge`). When `strictAirgap` is enabled via managed policy, non-loopback `bridgeUrl` overrides are rejected fail-closed.
2. **Fail-Closed Paste & DOM Action Gating:** Shadow-AI paste events (`chatgpt.com`, `claude.ai`, `gemini.google.com`, `copilot.microsoft.com`, `perplexity.ai`, `poe.com`, `grok.com`, `deepseek.com`) and mutating DOM proposals (`click`, `fill`, `submit`) require an explicit `ALLOW` or `HOLD_FOR_HUMAN_OK` + human confirmation token (`tok_...`) before execution (`tla/SovereignBrowserCompanionGate.tla`, `12,248` distinct states, `0` errors).
3. **Tenant Isolation:** Managed policies bind each browser profile to an explicit `tenantId`; cross-tenant approval tokens are rejected by `cz-browser-bridge`.

## Explicit Security Boundaries & Non-Goals

- **Same-User OS Process Boundary:** `cz-browser-bridge` binds to `127.0.0.1` (or Native Messaging stdio) under the logged-in OS user. A malicious local process already running as the same OS user can query `127.0.0.1:48721` or inspect user-writable files; `sovereign-browser-companion` is not an OS kernel sandbox.
- **Managed MDM Enforcement Required Against User Disablement:** Unpacked developer-mode installs can be disabled or edited by a local user with Chrome developer privileges. Production MSP and enterprise deployments must enforce `ExtensionInstallForcelist` and managed `storage.managed` policies via Jamf, Microsoft Intune, or NinjaOne (`mdm/examples/`).
- **Classifier Recall vs. Deterministic Regex Layer:** `cz-browser-bridge` combines deterministic secret/PII/PHI pattern checks with `Chargezen-Pulse-10M-ONNX` (`0.087 ms` CPU p50) and `Chargezen-Gate-4B-LoRA`. Novel obfuscated payloads outside both deterministic rules and model decision boundaries can still evade classification; high-risk write actions default to `HOLD_FOR_HUMAN_OK`.

## Reporting a Vulnerability

Report security vulnerabilities privately to **security@chargezen.com** with reproduction steps, extension/bridge version, and affected configuration. Please allow coordinated remediation before public disclosure. We acknowledge reports within 48 hours.
