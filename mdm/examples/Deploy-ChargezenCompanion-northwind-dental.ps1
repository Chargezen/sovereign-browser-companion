#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
# Chargezen Sovereign Browser Companion — NinjaOne / Microsoft Intune Policy Installer (acme-managed-security / northwind-dental)
$ExtensionId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
$Targets = @(
  @{
    ForcelistKey = 'HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist';
    ForcelistVal = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://clients2.google.com/service/update2/crx';
    PolicyKey    = 'HKLM:\SOFTWARE\Policies\Google\Chrome\3rdparty\extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\policy'
  },
  @{
    ForcelistKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist';
    ForcelistVal = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;https://edge.microsoft.com/extensionwebstorebase/v1/crx';
    PolicyKey    = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\3rdparty\extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\policy'
  }
)
$ShadowDomains = @('chatgpt.com', 'claude.ai', 'perplexity.ai', 'gemini.google.com', 'copilot.microsoft.com')
$AllowedPortals = @('https://portal.northwind-dental.example')

foreach ($T in $Targets) {
  New-Item -Path $T.ForcelistKey -Force | Out-Null
  New-ItemProperty -Path $T.ForcelistKey -Name '1' -Value $T.ForcelistVal -PropertyType String -Force | Out-Null
  New-Item -Path $T.PolicyKey -Force | Out-Null
  New-ItemProperty -Path $T.PolicyKey -Name 'tenant_id' -Value 'northwind-dental' -PropertyType String -Force | Out-Null
  New-ItemProperty -Path $T.PolicyKey -Name 'msp_org_id' -Value 'acme-managed-security' -PropertyType String -Force | Out-Null
  New-ItemProperty -Path $T.PolicyKey -Name 'bridge_url' -Value 'http://127.0.0.1:43119' -PropertyType String -Force | Out-Null
  New-ItemProperty -Path $T.PolicyKey -Name 'transport_mode' -Value 'loopback_http' -PropertyType String -Force | Out-Null
  New-ItemProperty -Path $T.PolicyKey -Name 'fail_closed_private' -Value 1 -PropertyType DWord -Force | Out-Null
  New-ItemProperty -Path $T.PolicyKey -Name 'psa_alert_sink' -Value 'connectwise_manage' -PropertyType String -Force | Out-Null

  $ShadowKey = Join-Path $T.PolicyKey 'shadow_ai_domains'
  if (Test-Path $ShadowKey) { Remove-Item -Path $ShadowKey -Recurse -Force }
  New-Item -Path $ShadowKey -Force | Out-Null
  for ($i = 0; $i -lt $ShadowDomains.Count; $i++) {
    New-ItemProperty -Path $ShadowKey -Name ([string]($i + 1)) -Value $ShadowDomains[$i] -PropertyType String -Force | Out-Null
  }

  $PortalKey = Join-Path $T.PolicyKey 'allowed_portal_origins'
  if (Test-Path $PortalKey) { Remove-Item -Path $PortalKey -Recurse -Force }
  New-Item -Path $PortalKey -Force | Out-Null
  for ($j = 0; $j -lt $AllowedPortals.Count; $j++) {
    New-ItemProperty -Path $PortalKey -Name ([string]($j + 1)) -Value $AllowedPortals[$j] -PropertyType String -Force | Out-Null
  }
}
Write-Output 'Installed Chargezen Sovereign Browser Companion MDM policy for acme-managed-security / northwind-dental.'
