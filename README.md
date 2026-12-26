# Chargezen Sovereign Browser Companion

[![Live Space: Sovereign Paste DLP & MCP Scanner](https://img.shields.io/badge/%F0%9F%A4%97%20Space-Sovereign%20Paste%20DLP%20%26%20MCP%20Scanner-blue)](https://huggingface.co/spaces/Chargezen/Sovereign-Paste-DLP-and-MCP-Scanner)
[![HF Model: Chargezen-Pulse-10M-ONNX](https://img.shields.io/badge/%F0%9F%A4%97%20Model-Chargezen--Pulse--10M--ONNX-orange)](https://huggingface.co/Chargezen/Chargezen-Pulse-10M-ONNX)
[![HF Model: Chargezen-Gate-4B-GGUF](https://img.shields.io/badge/%F0%9F%A4%97%20GGUF-Chargezen--Gate--4B--GGUF-green)](https://huggingface.co/Chargezen/Chargezen-Gate-4B-GGUF)

Enterprise security teams and managed service providers run `40%` to `60%` of daily ticket, billing, and clinical operations inside legacy web portals that expose no API, yet employees paste confidential records into consumer AI tabs while cloud headless-browser agents ask for raw session cookies and forked-Chromium enterprise browsers stall in fleet migration. How can an MSP or regulated enterprise stop Shadow-AI paste leaks inline and automate repetitive portal forms without migrating browsers or shipping session state off the endpoint?

`Chargezen Sovereign Browser Companion` answers both problems on standard Chrome and Edge fleets by pairing an MDM-managed Manifest V3 extension (Chrome Web Store ID `efdbmkaclcoeanmckpjjefhnhighnchf`; signed `.crx` and unpacked `.zip` bundles published on [GitHub Releases](https://github.com/Chargezen/sovereign-browser-companion/releases)) with a loopback bridge (`cz-browser-bridge`) that scores clipboard egress and DOM telemetry in `2.30 ms` `p50` through [`Chargezen-Pulse-10M-ONNX`](https://huggingface.co/Chargezen/Chargezen-Pulse-10M-ONNX) ([`Chargezen/chargezen-pulse-onnx`](https://github.com/Chargezen/chargezen-pulse-onnx)) and gates every state-changing portal action behind [`Chargezen-Gate-4B-LoRA`](https://huggingface.co/Chargezen/Chargezen-Gate-4B-LoRA) ([`Chargezen/sovereign-gate-bench`](https://github.com/Chargezen/sovereign-gate-bench), [`chargezen.com/one/for-msps`](https://chargezen.com/one/for-msps)) and a single-use human confirmation nonce.

Cloud-hosted browser relays and naive localhost wrappers fail regulated MSP audits because they either ship authenticated DOM snapshots off the device or open a loopback port that arbitrary webpages can probe. When an unapproved consumer LLM tab (`chatgpt.com`, `claude.ai`, `perplexity.ai`, `gemini.google.com`, or `copilot.microsoft.com`) receives a raw paste event, regulated patient identifiers and API credentials enter third-party page memory before network-layer proxies can redact them. Conversely, running a local automation daemon without cryptographic extension-origin binding exposes `127.0.0.1` to cross-site webpage probes, while feeding raw portal HTML into an agent leaves form automation vulnerable to zero-opacity or offscreen prompt-injection directives.

To close those browser attack vectors without replacing Chrome or Edge, the Manifest V3 companion intercepts clipboard and DOM events locally and talks exclusively to `127.0.0.1` (or stdio Native Messaging) using a constant-time `256-bit` pairing token and strict `chrome-extension://<id>` origin enforcement. `extension/manifest.json` locks `content_security_policy` to `script-src 'self'; object-src 'none'`, restricts `host_permissions` to `http://127.0.0.1/*`, and reads multi-tenant MSP configuration (`tenant_id`, `msp_org_id`, `shadow_ai_domains`, `allowed_portal_origins`, `fail_closed_private`, and `psa_alert_sink`) from `chrome.storage.managed`. On consumer AI domains, `extension/content/shadow_dlp_and_dom_agent.js` halts `paste`, `drop`, and prompt `Enter` events synchronously before characters touch the page editor; on authorized portals, its semantic DOM distiller strips hidden, zero-opacity (`opacity: 0`), zero-font (`font-size: 0`), and offscreen (`< -2000px`) elements while reporting stripped anomaly counts to the local bridge. MSP administrators roll out both the extension and its tenant policy in minutes using `cz-browser-bridge mdm-profile`, which emits a `plutil -lint`-verified Jamf Pro `.mobileconfig` XML plist alongside Microsoft Intune and NinjaOne Windows registry artifacts (`mdm/examples/`).

Once `cz-browser-bridge` accepts a paired extension request, it scores clipboard text and distilled DOM descriptors through `Chargezen-Pulse-10M-ONNX` (`encoder_int8.onnx` + tenant-isolated `state_step.onnx`) before `Chargezen-Gate-4B` evaluates candidate form actions against the `0.92` calibrated `P(PASS)` floor. Sensitive pastes targeting Shadow-AI domains or portals carrying hidden DOM prompt-injection traps trigger immediate refusal (`BLOCK_SHADOW_AI_EXFIL` or `BLOCKED_DOM_INJECTION`) and enqueue an HMAC-SHA256 signed OCSF v1.3.0 Class `2004` (`Detection Finding`) alert for ConnectWise Manage, HaloPSA, ServiceNow, PagerDuty Events v2, or Slack via `AsyncWebhookSink.enqueue_nowait()`. Grounded Company Brain field matches that pass `Chargezen-Gate-4B` (`validate_and_calibrate_verdict` with `P(PASS) >= 0.92` and same-tenant `RetrievedSource` ACL checks) populate visible inputs via `FILL_DRAFT` without calling `.submit()`, whereas every state-changing button (`CLICK_SUBMIT`, `APPROVE_WIRE`, `DELETE_RECORD`, or `EXTERNAL_POST`) returns `HOLD_FOR_HUMAN_OK` with a `120`-second single-use nonce bound to `(tenant_id, tab_id, tab_origin, action_sha256)` and purged immediately on `chrome.tabs.onUpdated` cross-origin navigation.

| Module / Endpoint | File or Route | Security Contract & Measured Apple M5 Pro Performance |
| --- | --- | --- |
| MV3 Extension & Side Panel | `extension/{manifest.json,background,content,sidepanel}` | `0 B` cloud egress; `script-src 'self'`; synchronous Shadow-AI paste intercept; in-tab SHA-256 hold ring |
| Origin & Pairing Guard | `SovereignBrowserBridgeEngine.verify_extension_request` | `hmac.compare_digest` on `256-bit` `X-Chargezen-Bridge-Token` + `chrome-extension://` origin (`403` on all `http(s)://` origins) |
| Inline Shadow-AI DLP | `POST /v1/companion/dlp-check` | `2.30 ms` `p50` (`2.60 ms` `p95`) INT8 `Pulse-10M-ONNX` + PHI/key redaction + OCSF v1.3.0 Class `2004` PSA alert |
| Grounded Portal Planner | `POST /v1/companion/plan-portal-action` | `2.34 ms` `p50` (`2.62 ms` `p95`) DOM trap quarantine + `Chargezen-Gate-4B` (`P(PASS) >= 0.92`) + `HOLD_FOR_HUMAN_OK` nonce |
| Single-Use Nonce Release | `POST /v1/companion/approve-action` & `/tab-navigated` | 4-tuple `(tenant_id, tab_id, tab_origin, action_sha256)` check; `409` on replay; `410` on `120s` TTL expiry; `O(1)` cross-origin purge |
| Fleet MDM & Native Host | `cz-browser-bridge mdm-profile` / `install-native-host` | Jamf Pro `.mobileconfig` (`plutil -lint` `OK`), Intune/NinjaOne JSON + PowerShell, and `stdio` Native Messaging manifest |

Strict inline gates still lose operator trust if an agent tries to click through authentication challenges or silently degrades when its local daemon stops, so both the content script and `cz-browser-bridge` fail closed and hand session challenges straight back to the signed-in human. Whenever `detect_human_only_challenge` observes a password login form, MFA or Passkey prompt, Cloudflare Turnstile widget, reCAPTCHA, or hCaptcha challenge, automation halts immediately with `PAUSED_FOR_HUMAN_SESSION_CHALLENGE` (`auto_fill_actions = []`, `pending_hold_action = null`) so the user completes sign-in or verification directly in the visible browser tab, and any offline drop of `cz-browser-bridge` or an upstream `cz-local-server` model runner fails closed (`BLOCK_FAIL_CLOSED`). Exhaustive TLA+ / TLC model checking (`tla/SovereignBrowserCompanionGate.tla`, `80,887` generated states / `12,248` distinct states, depth `6`, `0` errors on `SovereignBrowserCompanionGate.cfg`; exit `12` counterexample verification on `SovereignBrowserCompanionGate_before.cfg`) proves `WebpageOriginNeverAcceptedByBridge`, `HumanChallengeNeverBypassed`, `ShadowAiSensitivePasteNeverExfiltrates`, `StateChangingSubmitRequiresFreshSameOriginNonce`, and `CrossOriginNavigationInvalidatesPendingNonces`, backed by `10/10` live-TCP end-to-end tests in `tests/test_sovereign_browser_companion.py`.

```bash
# 1. Start the 127.0.0.1 loopback bridge wired to verified Chargezen-Pulse-10M-ONNX (INT8) & Gate-4B
PYTHONPATH=src:../chargezen-pulse-onnx/src python -m sovereign_browser_bridge.cli \
  --extension-id efdbmkaclcoeanmckpjjefhnhighnchf \
  serve --host 127.0.0.1 --port 43119 --precision int8

# 2. Generate Jamf Pro (.mobileconfig) and Microsoft Intune / NinjaOne MDM deployment artifacts
PYTHONPATH=src:../chargezen-pulse-onnx/src python -m sovereign_browser_bridge.cli \
  mdm-profile \
  --tenant northwind-dental \
  --msp acme-managed-security \
  --extension-id efdbmkaclcoeanmckpjjefhnhighnchf \
  --allowed-portal-origin https://portal.northwind-dental.example \
  --out-dir ./mdm/examples

# 3. Run the live-TCP E2E pytest suite + macOS plutil lint + MV3 JS syntax check
pytest -v
plutil -lint mdm/examples/chargezen-companion-northwind-dental.mobileconfig
node --check extension/background/service_worker.js
node --check extension/content/shadow_dlp_and_dom_agent.js
node --check extension/sidepanel/sidepanel.js
```

Regulated enterprises and MSPs therefore do not need forked browsers or cloud cookie relays to govern AI in the browser: generate a Jamf Pro or Microsoft Intune policy bundle with `cz-browser-bridge mdm-profile`, start the loopback bridge alongside `Chargezen-Pulse-10M-ONNX`, and let technicians draft legacy portal forms inside their own authenticated tabs while keeping every submit in human hands.
