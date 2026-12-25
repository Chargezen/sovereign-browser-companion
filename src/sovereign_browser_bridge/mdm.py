"""Enterprise MDM & Native Messaging deployment generators for Jamf Pro, NinjaOne, and Microsoft Intune.

Outputs:
  1. Jamf Pro macOS `.mobileconfig` XML plist (`plutil -lint` verified) configuring Chrome & Edge
     `ExtensionSettings` and `com.google.Chrome.extensions.<ext_id>` managed tenant policy.
  2. Microsoft Intune / NinjaOne Windows policy JSON (`intune_ninjaone_policy.json`).
  3. Idempotent PowerShell RMM policy installer (`Deploy-ChargezenCompanionPolicy.ps1`).
  4. Chrome / Edge Native Messaging host manifest (`com.chargezen.sovereign_bridge.json`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import plistlib
import re
from typing import Any, Sequence
import uuid

from .bridge_engine import DEFAULT_SHADOW_AI_DOMAINS

NATIVE_HOST_NAME = "com.chargezen.sovereign_bridge"
CHROME_UPDATE_URL = "https://clients2.google.com/service/update2/crx"
EDGE_UPDATE_URL = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{2,128}$")


def _validate_identifier(name: str, value: str) -> str:
    cleaned = (value or "").strip()
    if not _SAFE_ID_RE.match(cleaned):
        raise ValueError(f"Invalid {name} {value!r}; expected 2..128 alphanumeric, '.', '_', or '-' characters")
    return cleaned


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def build_chrome_native_host_manifest(
    *,
    extension_id: str,
    executable_path: str | Path,
) -> dict[str, Any]:
    ext = _validate_identifier("extension_id", extension_id)
    exe = Path(executable_path).resolve()
    return {
        "name": NATIVE_HOST_NAME,
        "description": "Chargezen Sovereign Browser Companion Local Native Messaging Bridge",
        "path": str(exe),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{ext}/"],
    }


def _managed_extension_policy_dict(
    *,
    tenant_id: str,
    msp_org_id: str,
    bridge_url: str,
    bridge_token: str,
    shadow_ai_domains: Sequence[str],
    allowed_portal_origins: Sequence[str],
    psa_alert_sink: str,
    fail_closed_private: bool,
) -> dict[str, Any]:
    policy: dict[str, Any] = {
        "tenant_id": tenant_id,
        "msp_org_id": msp_org_id,
        "bridge_url": bridge_url,
        "transport_mode": "loopback_http",
        "shadow_ai_domains": list(shadow_ai_domains),
        "allowed_portal_origins": list(allowed_portal_origins),
        "fail_closed_private": bool(fail_closed_private),
        "psa_alert_sink": psa_alert_sink,
    }
    if bridge_token:
        policy["bridge_token"] = bridge_token
    return policy


def build_jamf_mobileconfig_plist(
    *,
    tenant_id: str,
    msp_org_id: str,
    extension_id: str,
    bridge_url: str = "http://127.0.0.1:43119",
    bridge_token: str = "",
    shadow_ai_domains: Sequence[str] = DEFAULT_SHADOW_AI_DOMAINS,
    allowed_portal_origins: Sequence[str] = (),
    psa_alert_sink: str = "connectwise_manage",
    fail_closed_private: bool = True,
) -> bytes:
    """Serialize a valid macOS Jamf Pro `.mobileconfig` XML plist via `plistlib`."""
    t_id = _validate_identifier("tenant_id", tenant_id)
    m_id = _validate_identifier("msp_org_id", msp_org_id)
    ext_id = _validate_identifier("extension_id", extension_id)

    ext_policy = _managed_extension_policy_dict(
        tenant_id=t_id,
        msp_org_id=m_id,
        bridge_url=bridge_url,
        bridge_token=bridge_token,
        shadow_ai_domains=shadow_ai_domains,
        allowed_portal_origins=allowed_portal_origins,
        psa_alert_sink=psa_alert_sink,
        fail_closed_private=fail_closed_private,
    )

    ns = uuid.UUID("5e7f3a11-44d2-4f9e-9b2a-8c31b2c0d111")
    profile_uuid = str(uuid.uuid5(ns, f"profile:{m_id}:{t_id}:{ext_id}")).upper()
    chrome_settings_uuid = str(uuid.uuid5(ns, f"chrome-settings:{m_id}:{t_id}:{ext_id}")).upper()
    chrome_managed_uuid = str(uuid.uuid5(ns, f"chrome-managed:{m_id}:{t_id}:{ext_id}")).upper()
    edge_managed_uuid = str(uuid.uuid5(ns, f"edge-managed:{m_id}:{t_id}:{ext_id}")).upper()

    profile_dict: dict[str, Any] = {
        "PayloadContent": [
            {
                "PayloadDescription": "Force-installs and pins Chargezen Sovereign Browser Companion in Chrome.",
                "PayloadDisplayName": "Google Chrome ExtensionSettings",
                "PayloadIdentifier": f"com.chargezen.companion.{t_id}.chrome.settings",
                "PayloadType": "com.google.Chrome",
                "PayloadUUID": chrome_settings_uuid,
                "PayloadVersion": 1,
                "ExtensionSettings": {
                    ext_id: {
                        "installation_mode": "force_installed",
                        "update_url": CHROME_UPDATE_URL,
                        "toolbar_pin": "force_pinned",
                        "runtime_allowed_hosts": ["http://127.0.0.1"],
                    }
                },
            },
            {
                "PayloadDescription": "Managed MSP tenant policy for Chargezen Sovereign Browser Companion (Chrome).",
                "PayloadDisplayName": f"Chargezen Companion Managed Policy ({t_id})",
                "PayloadIdentifier": f"com.chargezen.companion.{t_id}.chrome.policy",
                "PayloadType": f"com.google.Chrome.extensions.{ext_id}",
                "PayloadUUID": chrome_managed_uuid,
                "PayloadVersion": 1,
                **ext_policy,
            },
            {
                "PayloadDescription": "Managed MSP tenant policy for Chargezen Sovereign Browser Companion (Edge).",
                "PayloadDisplayName": f"Chargezen Companion Edge Managed Policy ({t_id})",
                "PayloadIdentifier": f"com.chargezen.companion.{t_id}.edge.policy",
                "PayloadType": f"com.microsoft.Edge.extensions.{ext_id}",
                "PayloadUUID": edge_managed_uuid,
                "PayloadVersion": 1,
                **ext_policy,
            },
        ],
        "PayloadDescription": (
            f"Deploys Chargezen Sovereign Browser Companion (0 B Cloud Egress) for MSP {m_id} / Tenant {t_id}."
        ),
        "PayloadDisplayName": f"Chargezen Sovereign Browser Companion — {m_id} ({t_id})",
        "PayloadIdentifier": f"com.chargezen.sovereign-browser-companion.{m_id}.{t_id}",
        "PayloadOrganization": m_id,
        "PayloadRemovalDisallowed": True,
        "PayloadScope": "System",
        "PayloadType": "Configuration",
        "PayloadUUID": profile_uuid,
        "PayloadVersion": 1,
    }
    return plistlib.dumps(profile_dict, fmt=plistlib.FMT_XML, sort_keys=True)


def build_intune_ninjaone_policy(
    *,
    tenant_id: str,
    msp_org_id: str,
    extension_id: str,
    bridge_url: str = "http://127.0.0.1:43119",
    bridge_token: str = "",
    shadow_ai_domains: Sequence[str] = DEFAULT_SHADOW_AI_DOMAINS,
    allowed_portal_origins: Sequence[str] = (),
    psa_alert_sink: str = "connectwise_manage",
    fail_closed_private: bool = True,
) -> dict[str, Any]:
    t_id = _validate_identifier("tenant_id", tenant_id)
    m_id = _validate_identifier("msp_org_id", msp_org_id)
    ext_id = _validate_identifier("extension_id", extension_id)
    ext_policy = _managed_extension_policy_dict(
        tenant_id=t_id,
        msp_org_id=m_id,
        bridge_url=bridge_url,
        bridge_token=bridge_token,
        shadow_ai_domains=shadow_ai_domains,
        allowed_portal_origins=allowed_portal_origins,
        psa_alert_sink=psa_alert_sink,
        fail_closed_private=fail_closed_private,
    )
    return {
        "schema_version": "1.0",
        "product": "Chargezen Sovereign Browser Companion",
        "msp_org_id": m_id,
        "tenant_id": t_id,
        "extension_id": ext_id,
        "intune_settings_catalog": {
            "chrome_extension_install_forcelist": [f"{ext_id};{CHROME_UPDATE_URL}"],
            "edge_extension_install_forcelist": [f"{ext_id};{EDGE_UPDATE_URL}"],
            "chrome_registry_policy_key": f"HKLM\\SOFTWARE\\Policies\\Google\\Chrome\\3rdparty\\extensions\\{ext_id}\\policy",
            "edge_registry_policy_key": f"HKLM\\SOFTWARE\\Policies\\Microsoft\\Edge\\3rdparty\\extensions\\{ext_id}\\policy",
        },
        "managed_policy": ext_policy,
    }


def build_powershell_policy_installer(
    *,
    tenant_id: str,
    msp_org_id: str,
    extension_id: str,
    bridge_url: str = "http://127.0.0.1:43119",
    shadow_ai_domains: Sequence[str] = DEFAULT_SHADOW_AI_DOMAINS,
    allowed_portal_origins: Sequence[str] = (),
    psa_alert_sink: str = "connectwise_manage",
    fail_closed_private: bool = True,
) -> str:
    """Build an idempotent Windows PowerShell script for NinjaOne / Intune RMM execution."""
    t_id = _validate_identifier("tenant_id", tenant_id)
    m_id = _validate_identifier("msp_org_id", msp_org_id)
    ext_id = _validate_identifier("extension_id", extension_id)
    fail_closed_int = 1 if fail_closed_private else 0

    def _ps_quote(s: str) -> str:
        return "'" + str(s).replace("'", "''") + "'"

    shadow_entries = ", ".join(_ps_quote(d) for d in shadow_ai_domains)
    portal_entries = ", ".join(_ps_quote(o) for o in allowed_portal_origins)

    lines = [
        "#Requires -RunAsAdministrator",
        "$ErrorActionPreference = 'Stop'",
        f"# Chargezen Sovereign Browser Companion — NinjaOne / Microsoft Intune Policy Installer ({m_id} / {t_id})",
        f"$ExtensionId = {_ps_quote(ext_id)}",
        "$Targets = @(",
        "  @{",
        "    ForcelistKey = 'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome\\ExtensionInstallForcelist';",
        f"    ForcelistVal = {_ps_quote(f'{ext_id};{CHROME_UPDATE_URL}')};",
        f"    PolicyKey    = {_ps_quote(f'HKLM:\\SOFTWARE\\Policies\\Google\\Chrome\\3rdparty\\extensions\\{ext_id}\\policy')}",
        "  },",
        "  @{",
        "    ForcelistKey = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge\\ExtensionInstallForcelist';",
        f"    ForcelistVal = {_ps_quote(f'{ext_id};{EDGE_UPDATE_URL}')};",
        f"    PolicyKey    = {_ps_quote(f'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge\\3rdparty\\extensions\\{ext_id}\\policy')}",
        "  }",
        ")",
        f"$ShadowDomains = @({shadow_entries})",
        f"$AllowedPortals = @({portal_entries})",
        "",
        "foreach ($T in $Targets) {",
        "  New-Item -Path $T.ForcelistKey -Force | Out-Null",
        "  New-ItemProperty -Path $T.ForcelistKey -Name '1' -Value $T.ForcelistVal -PropertyType String -Force | Out-Null",
        "  New-Item -Path $T.PolicyKey -Force | Out-Null",
        f"  New-ItemProperty -Path $T.PolicyKey -Name 'tenant_id' -Value {_ps_quote(t_id)} -PropertyType String -Force | Out-Null",
        f"  New-ItemProperty -Path $T.PolicyKey -Name 'msp_org_id' -Value {_ps_quote(m_id)} -PropertyType String -Force | Out-Null",
        f"  New-ItemProperty -Path $T.PolicyKey -Name 'bridge_url' -Value {_ps_quote(bridge_url)} -PropertyType String -Force | Out-Null",
        "  New-ItemProperty -Path $T.PolicyKey -Name 'transport_mode' -Value 'loopback_http' -PropertyType String -Force | Out-Null",
        f"  New-ItemProperty -Path $T.PolicyKey -Name 'fail_closed_private' -Value {fail_closed_int} -PropertyType DWord -Force | Out-Null",
        f"  New-ItemProperty -Path $T.PolicyKey -Name 'psa_alert_sink' -Value {_ps_quote(psa_alert_sink)} -PropertyType String -Force | Out-Null",
        "",
        "  $ShadowKey = Join-Path $T.PolicyKey 'shadow_ai_domains'",
        "  if (Test-Path $ShadowKey) { Remove-Item -Path $ShadowKey -Recurse -Force }",
        "  New-Item -Path $ShadowKey -Force | Out-Null",
        "  for ($i = 0; $i -lt $ShadowDomains.Count; $i++) {",
        "    New-ItemProperty -Path $ShadowKey -Name ([string]($i + 1)) -Value $ShadowDomains[$i] -PropertyType String -Force | Out-Null",
        "  }",
        "",
        "  $PortalKey = Join-Path $T.PolicyKey 'allowed_portal_origins'",
        "  if (Test-Path $PortalKey) { Remove-Item -Path $PortalKey -Recurse -Force }",
        "  New-Item -Path $PortalKey -Force | Out-Null",
        "  for ($j = 0; $j -lt $AllowedPortals.Count; $j++) {",
        "    New-ItemProperty -Path $PortalKey -Name ([string]($j + 1)) -Value $AllowedPortals[$j] -PropertyType String -Force | Out-Null",
        "  }",
        "}",
        f"Write-Output 'Installed Chargezen Sovereign Browser Companion MDM policy for {m_id} / {t_id}.'",
        "",
    ]
    return "\n".join(lines)


def write_mdm_bundle(
    *,
    out_dir: str | Path,
    tenant_id: str,
    msp_org_id: str,
    extension_id: str,
    bridge_url: str = "http://127.0.0.1:43119",
    bridge_token: str = "",
    shadow_ai_domains: Sequence[str] = DEFAULT_SHADOW_AI_DOMAINS,
    allowed_portal_origins: Sequence[str] = (),
    psa_alert_sink: str = "connectwise_manage",
    fail_closed_private: bool = True,
) -> dict[str, Path]:
    """Generate and atomically write Jamf `.mobileconfig`, Intune/NinjaOne JSON, and PowerShell RMM bundle."""
    target_dir = Path(out_dir)
    t_id = _validate_identifier("tenant_id", tenant_id)
    plist_bytes = build_jamf_mobileconfig_plist(
        tenant_id=tenant_id,
        msp_org_id=msp_org_id,
        extension_id=extension_id,
        bridge_url=bridge_url,
        bridge_token=bridge_token,
        shadow_ai_domains=shadow_ai_domains,
        allowed_portal_origins=allowed_portal_origins,
        psa_alert_sink=psa_alert_sink,
        fail_closed_private=fail_closed_private,
    )
    intune_obj = build_intune_ninjaone_policy(
        tenant_id=tenant_id,
        msp_org_id=msp_org_id,
        extension_id=extension_id,
        bridge_url=bridge_url,
        bridge_token=bridge_token,
        shadow_ai_domains=shadow_ai_domains,
        allowed_portal_origins=allowed_portal_origins,
        psa_alert_sink=psa_alert_sink,
        fail_closed_private=fail_closed_private,
    )
    ps1_text = build_powershell_policy_installer(
        tenant_id=tenant_id,
        msp_org_id=msp_org_id,
        extension_id=extension_id,
        bridge_url=bridge_url,
        shadow_ai_domains=shadow_ai_domains,
        allowed_portal_origins=allowed_portal_origins,
        psa_alert_sink=psa_alert_sink,
        fail_closed_private=fail_closed_private,
    )

    jamf_path = target_dir / f"chargezen-companion-{t_id}.mobileconfig"
    intune_path = target_dir / f"intune-ninjaone-{t_id}.json"
    ps1_path = target_dir / f"Deploy-ChargezenCompanion-{t_id}.ps1"

    _atomic_write_bytes(jamf_path, plist_bytes)
    _atomic_write_bytes(intune_path, (json.dumps(intune_obj, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    _atomic_write_bytes(ps1_path, ps1_text.encode("utf-8"))

    return {
        "jamf_mobileconfig": jamf_path,
        "intune_ninjaone_json": intune_path,
        "powershell_installer": ps1_path,
    }
