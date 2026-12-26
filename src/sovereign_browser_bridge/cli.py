"""`cz-browser-bridge` CLI entry point for loopback HTTP, Native Messaging stdio, and MDM generation."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
from typing import Sequence
import urllib.request

from .bridge_engine import (
    DEFAULT_HF_MODEL_REPO,
    DEFAULT_ONNX_DIR,
    DEFAULT_SHADOW_AI_DOMAINS,
    AsyncWebhookSink,
    SovereignBrowserBridgeEngine,
    generate_bridge_token,
)
from .http_server import SovereignBrowserBridgeServer, run_native_messaging_loop
from .mdm import NATIVE_HOST_NAME, build_chrome_native_host_manifest, write_mdm_bundle

DEFAULT_TOKEN_PATH = Path.home() / ".chargezen" / "sovereign_browser_bridge.token"


def _load_or_mint_token(token_file: Path, explicit_token: str | None = None) -> str:
    if explicit_token and explicit_token.strip():
        return explicit_token.strip()
    env_tok = os.environ.get("CZ_BROWSER_BRIDGE_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if token_file.is_file():
        existing = token_file.read_text(encoding="utf-8").strip()
        if len(existing) >= 32:
            return existing
    fresh = generate_bridge_token()
    token_file.parent.mkdir(parents=True, exist_ok=True)
    tmp = token_file.with_suffix(".token.tmp")
    tmp.write_text(fresh + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, token_file)
    return fresh


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cz-browser-bridge",
        description="Chargezen Sovereign Browser Companion local 127.0.0.1 / Native-Messaging bridge and MDM generator.",
    )
    parser.add_argument(
        "--native-messaging",
        action="store_true",
        help="Run Chrome/Edge Native Messaging 4-byte length-prefixed JSON stdio loop.",
    )
    parser.add_argument(
        "--onnx-dir",
        type=Path,
        default=DEFAULT_ONNX_DIR,
        help="Path to verified Chargezen-Pulse-10M-ONNX directory (manifest.json + encoder_int8.onnx).",
    )
    parser.add_argument(
        "--hf-repo",
        default=DEFAULT_HF_MODEL_REPO,
        help="Hugging Face Hub repo ID fetched via hf_hub_download when local --onnx-dir is absent.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Air-gapped mode: refuse any network download if local weights are missing.",
    )
    parser.add_argument(
        "--token-file",
        type=Path,
        default=DEFAULT_TOKEN_PATH,
        help="Path to 0600 local 256-bit X-Chargezen-Bridge-Token file.",
    )
    parser.add_argument(
        "--extension-id",
        action="append",
        default=[],
        help="Optional allowlisted Chrome/Edge extension ID(s).",
    )

    sub = parser.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Start 127.0.0.1 loopback HTTP daemon.")
    serve_p.add_argument("--host", default="127.0.0.1", help="Loopback bind host (127.0.0.1 only).")
    serve_p.add_argument("--port", type=int, default=43119, help="Loopback TCP port (default: 43119).")
    serve_p.add_argument("--precision", choices=("int8", "fp32"), default="int8")
    serve_p.add_argument("--gate-server-url", default="", help="Optional loopback cz-local-server /v1/chat/completions URL.")
    serve_p.add_argument("--webhook-url", default="", help="Optional downstream PSA/SIEM OCSF webhook URL.")
    serve_p.add_argument("--webhook-secret", default="", help="HMAC-SHA256 secret for --webhook-url.")
    serve_p.add_argument(
        "--webhook-target",
        default="connectwise_manage",
        choices=("connectwise_manage", "halopsa", "servicenow", "pagerduty_events_v2", "slack"),
    )

    status_p = sub.add_parser("status", help="Query live /healthz status of local cz-browser-bridge.")
    status_p.add_argument("--bridge-url", default="http://127.0.0.1:43119")

    nh_p = sub.add_parser("install-native-host", help="Write Chrome/Edge Native Messaging host manifest JSON.")
    nh_p.add_argument("--extension-id", required=True, dest="nh_extension_id", help="32-char Chrome/Edge extension ID.")
    nh_p.add_argument("--executable", default=sys.executable, help="Path to cz-browser-bridge wrapper executable.")
    nh_p.add_argument("--out-dir", type=Path, required=True, help="Target NativeMessagingHosts directory.")

    mdm_p = sub.add_parser("mdm-profile", help="Generate Jamf Pro .mobileconfig and Intune/NinjaOne MDM artifacts.")
    mdm_p.add_argument("--tenant", required=True, help="Client tenant_id.")
    mdm_p.add_argument("--msp", required=True, help="Managing MSP organization identifier.")
    mdm_p.add_argument("--extension-id", required=True, dest="mdm_extension_id", help="Chrome/Edge extension ID.")
    mdm_p.add_argument("--out-dir", type=Path, default=Path("./mdm/out"), help="Output directory for MDM bundle.")
    mdm_p.add_argument("--bridge-url", default="http://127.0.0.1:43119")
    mdm_p.add_argument("--psa-sink", default="connectwise_manage")
    mdm_p.add_argument(
        "--allowed-portal-origin",
        action="append",
        default=[],
        help="Repeatable authorized legacy web portal origin (e.g., https://portal.client.example).",
    )
    mdm_p.add_argument(
        "--shadow-ai-domain",
        action="append",
        default=[],
        help="Repeatable Shadow-AI domain override (defaults to chatgpt.com, claude.ai, perplexity.ai, gemini.google.com, copilot.microsoft.com).",
    )
    return parser


async def _run_daemon(args: argparse.Namespace, token: str) -> None:
    sink = AsyncWebhookSink(
        webhook_url=args.webhook_url or None,
        webhook_secret=args.webhook_secret or None,
        target=args.webhook_target,
    )
    engine = SovereignBrowserBridgeEngine(
        bridge_token=token,
        onnx_dir=args.onnx_dir,
        hf_repo=args.hf_repo,
        offline=args.offline,
        pulse_precision=args.precision,
        allowed_extension_ids=args.extension_id,
        gate_server_url=args.gate_server_url or None,
        webhook_sink=sink,
    )
    server = SovereignBrowserBridgeServer(engine)
    host, port = await server.start(host=args.host, port=args.port)
    print(
        json.dumps(
            {
                "status": "listening",
                "bind": f"http://{host}:{port}",
                "token_file": str(args.token_file),
                "pulse_onnx_verified": engine.pulse_engine.manifest_verified,
                "pulse_precision": engine.pulse_engine.precision,
            }
        ),
        flush=True,
    )
    stop_future: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    try:
        await stop_future
    except asyncio.CancelledError:
        pass
    finally:
        await server.close()


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.native_messaging:
        token = _load_or_mint_token(args.token_file)
        engine = SovereignBrowserBridgeEngine(
            bridge_token=token,
            onnx_dir=args.onnx_dir,
            hf_repo=args.hf_repo,
            offline=args.offline,
            allowed_extension_ids=args.extension_id,
        )
        run_native_messaging_loop(engine, sys.stdin.buffer, sys.stdout.buffer)
        return 0

    if args.command == "mdm-profile":
        shadow_list = args.shadow_ai_domain if args.shadow_ai_domain else list(DEFAULT_SHADOW_AI_DOMAINS)
        written = write_mdm_bundle(
            out_dir=args.out_dir,
            tenant_id=args.tenant,
            msp_org_id=args.msp,
            extension_id=args.mdm_extension_id,
            bridge_url=args.bridge_url,
            shadow_ai_domains=shadow_list,
            allowed_portal_origins=args.allowed_portal_origin,
            psa_alert_sink=args.psa_sink,
        )
        print(json.dumps({k: str(v) for k, v in written.items()}, indent=2))
        return 0

    if args.command == "install-native-host":
        manifest = build_chrome_native_host_manifest(
            extension_id=args.nh_extension_id,
            executable_path=args.executable,
        )
        args.out_dir.mkdir(parents=True, exist_ok=True)
        out_path = args.out_dir / f"{NATIVE_HOST_NAME}.json"
        tmp = out_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, out_path)
        print(str(out_path))
        return 0

    if args.command == "status":
        token = _load_or_mint_token(args.token_file)
        req = urllib.request.Request(
            f"{args.bridge_url.rstrip('/')}/healthz",
            headers={"X-Chargezen-Bridge-Token": token, "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            print(resp.read().decode("utf-8"))
        return 0

    if args.command == "serve":
        token = _load_or_mint_token(args.token_file)
        try:
            asyncio.run(_run_daemon(args, token))
        except KeyboardInterrupt:
            pass
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
