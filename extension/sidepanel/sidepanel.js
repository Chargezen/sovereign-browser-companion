"use strict";

/**
 * Chargezen Sovereign Browser Companion — Enterprise Side Panel Controller
 */

(() => {
  const healthPill = document.getElementById("bridge-health-pill");
  const tenantLabel = document.getElementById("tenant-label");
  const pulseStatus = document.getElementById("pulse-status");
  const gateStatus = document.getElementById("gate-status");
  const psaSinkLabel = document.getElementById("psa-sink-label");
  const pairingPanel = document.getElementById("pairing-panel");
  const pairingForm = document.getElementById("pairing-form");
  const inputTenantId = document.getElementById("input-tenant-id");
  const inputBridgeUrl = document.getElementById("input-bridge-url");
  const inputBridgeToken = document.getElementById("input-bridge-token");
  const companyBrainTextarea = document.getElementById("company-brain-json");
  const btnAutoDraft = document.getElementById("btn-auto-draft");
  const btnSummarizePsa = document.getElementById("btn-summarize-psa");
  const actionResultBox = document.getElementById("action-result-box");
  const holdCard = document.getElementById("hold-approval-card");
  const holdSummary = document.getElementById("hold-action-summary");
  const holdSha = document.getElementById("hold-action-sha");
  const btnApproveOnce = document.getElementById("btn-approve-once");
  const btnRejectHold = document.getElementById("btn-reject-hold");
  const btnRefreshAudit = document.getElementById("btn-refresh-audit");
  const auditList = document.getElementById("audit-list");

  let currentPendingHold = null;

  function sendRuntimeMessage(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (res) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
          return;
        }
        resolve(res || { ok: false, error: "Empty response" });
      });
    });
  }

  async function getActiveTab() {
    if (!chrome.tabs || !chrome.tabs.query) {
      return null;
    }
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return tabs && tabs.length > 0 ? tabs[0] : null;
  }

  function showStatusMessage(text, tone) {
    actionResultBox.hidden = false;
    if (tone === "warning") {
      actionResultBox.setAttribute("data-tone", "warning");
    } else {
      actionResultBox.removeAttribute("data-tone");
    }
    actionResultBox.textContent = text;
  }

  function renderPendingHold(holdObj) {
    currentPendingHold = holdObj || null;
    if (!currentPendingHold) {
      holdCard.hidden = true;
      return;
    }
    holdCard.hidden = false;
    holdSummary.textContent = `${currentPendingHold.action_kind || "CLICK_SUBMIT"} on "${currentPendingHold.target_label || "Submit"}" (${currentPendingHold.tab_origin || "active tab"})`;
    holdSha.textContent = `SHA-256: ${currentPendingHold.action_sha256}`;
  }

  async function refreshAuditReceipts() {
    const res = await sendRuntimeMessage({ type: "CZ_GET_AUDIT_LOG" });
    auditList.textContent = "";
    const entries = res && Array.isArray(res.entries) ? res.entries : [];
    if (entries.length === 0) {
      const empty = document.createElement("li");
      empty.className = "cz-audit-empty";
      empty.textContent = res.ok
        ? "No browser actions recorded in this session yet."
        : "Connect cz-browser-bridge to view SHA-256 audit receipts.";
      auditList.appendChild(empty);
      return;
    }

    for (const entry of entries.slice(0, 10)) {
      const li = document.createElement("li");
      li.className = "cz-audit-item";

      const head = document.createElement("div");
      head.className = "cz-audit-head";
      const evSpan = document.createElement("span");
      evSpan.textContent = `${entry.event_type} · ${entry.verdict}`;
      const tsSpan = document.createElement("span");
      tsSpan.textContent = entry.surface || "companion";
      head.append(evSpan, tsSpan);

      const hashLine = document.createElement("div");
      hashLine.className = "cz-audit-hash";
      hashLine.textContent = `sha256:${entry.receipt_sha256}`;

      li.append(head, hashLine);
      auditList.appendChild(li);
    }
  }

  async function refreshHealthAndPolicy() {
    const tab = await getActiveTab();
    const res = await sendRuntimeMessage({
      type: "CZ_GET_POLICY_AND_HEALTH",
      active_tab_id: tab ? tab.id : undefined
    });

    const pol = res.policy || {};
    tenantLabel.textContent = `${pol.msp_org_id || "msp"} / ${pol.tenant_id || "tenant"}`;
    psaSinkLabel.textContent = pol.psa_alert_sink || "connectwise_manage";
    inputTenantId.value = pol.tenant_id || "tenant_local_default";
    inputBridgeUrl.value = pol.bridge_url || "http://127.0.0.1:43119";

    if (pol.managed_enforced) {
      pairingPanel.hidden = true;
    } else {
      pairingPanel.hidden = false;
    }

    if (res.bridge_online && res.health) {
      healthPill.setAttribute("data-online", "true");
      healthPill.textContent = "Bridge Online";
      pulseStatus.textContent = res.health.pulse_manifest_verified
        ? `INT8 Verified (${res.health.pulse_precision || "int8"})`
        : "Unverified (Fail-Closed)";
      gateStatus.textContent = `Gate-4B Ready (floor ${res.health.gate_pass_floor || 0.92})`;
    } else {
      healthPill.setAttribute("data-online", "false");
      healthPill.textContent = pol.has_token ? "Bridge Offline (Fail-Closed)" : "Needs Pairing Token";
      pulseStatus.textContent = "Offline (Fail-Closed)";
      gateStatus.textContent = "Offline (Fail-Closed)";
    }

    renderPendingHold(res.pending_hold || null);
    await refreshAuditReceipts();
  }

  async function runPortalAction(mode) {
    const tab = await getActiveTab();
    if (!tab || typeof tab.id !== "number" || !tab.url) {
      showStatusMessage("Open an HTTP/HTTPS web portal tab before running companion actions.", "warning");
      return;
    }

    let facts = {};
    try {
      facts = JSON.parse(companyBrainTextarea.value || "{}");
    } catch (_err) {
      showStatusMessage("Company Brain JSON must be a valid JSON object.", "warning");
      return;
    }

    let tabOrigin = "";
    try {
      tabOrigin = new URL(tab.url).origin;
    } catch (_err) {
      showStatusMessage("Active tab does not have a valid web origin.", "warning");
      return;
    }

    const domRes = await new Promise((resolve) => {
      chrome.tabs.sendMessage(tab.id, { type: "CZ_COLLECT_DOM_DESCRIPTOR" }, (resp) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
          return;
        }
        resolve(resp || { ok: false });
      });
    });

    if (!domRes.ok || !domRes.descriptor) {
      showStatusMessage("Could not inspect active tab DOM. Reload the portal tab and try again.", "warning");
      return;
    }

    const planRes = await sendRuntimeMessage({
      type: "CZ_PLAN_PORTAL_ACTION",
      numeric_tab_id: tab.id,
      tab_origin: tabOrigin,
      mode,
      page_descriptor: domRes.descriptor,
      company_brain_facts: facts
    });

    if (!planRes.ok) {
      showStatusMessage(planRes.error || "Portal action blocked fail-closed.", "warning");
      await refreshAuditReceipts();
      return;
    }

    await new Promise((resolve) => {
      chrome.tabs.sendMessage(tab.id, { type: "CZ_APPLY_PORTAL_PLAN", plan: planRes }, () => resolve());
    });

    if (planRes.status === "PAUSED_FOR_HUMAN_SESSION_CHALLENGE") {
      renderPendingHold(null);
      showStatusMessage(
        planRes.human_handoff_reason ||
          "Paused for human login, MFA, or CAPTCHA verification directly in your browser tab.",
        "warning"
      );
    } else if (planRes.status === "BLOCKED_DOM_INJECTION" || planRes.status === "BLOCKED_POLICY") {
      renderPendingHold(null);
      showStatusMessage(planRes.error || "Blocked by Pulse-10M-ONNX / Gate-4B policy check.", "warning");
    } else if (planRes.pending_hold_action) {
      renderPendingHold({
        ...planRes.pending_hold_action,
        tab_id: String(tab.id),
        tab_origin: tabOrigin
      });
      const draftCount = Array.isArray(planRes.auto_fill_actions) ? planRes.auto_fill_actions.length : 0;
      const summaryNote = planRes.psa_summary ? ` Summary: ${planRes.psa_summary}` : "";
      showStatusMessage(
        `Filled ${draftCount} grounded draft field(s). State-changing action held for human confirmation.${summaryNote}`,
        "info"
      );
    } else {
      renderPendingHold(null);
      const draftCount = Array.isArray(planRes.auto_fill_actions) ? planRes.auto_fill_actions.length : 0;
      const summaryNote = planRes.psa_summary ? ` Summary: ${planRes.psa_summary}` : "";
      showStatusMessage(`Completed (${planRes.status}): ${draftCount} field(s) drafted.${summaryNote}`, "info");
    }

    await refreshAuditReceipts();
  }

  pairingForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const res = await sendRuntimeMessage({
      type: "CZ_SAVE_LOCAL_PAIRING",
      tenant_id: inputTenantId.value,
      bridge_url: inputBridgeUrl.value,
      bridge_token: inputBridgeToken.value
    });
    if (!res.ok) {
      showStatusMessage(res.error || "Failed to save pairing settings.", "warning");
      return;
    }
    inputBridgeToken.value = "";
    showStatusMessage("Saved local 127.0.0.1 pairing token.", "info");
    await refreshHealthAndPolicy();
  });

  btnAutoDraft.addEventListener("click", () => runPortalAction("auto_draft_form"));
  btnSummarizePsa.addEventListener("click", () => runPortalAction("summarize_to_psa"));

  btnApproveOnce.addEventListener("click", async () => {
    if (!currentPendingHold) {
      return;
    }
    const tab = await getActiveTab();
    const tabOrigin = tab && tab.url ? new URL(tab.url).origin : currentPendingHold.tab_origin;
    const res = await sendRuntimeMessage({
      type: "CZ_APPROVE_ACTION",
      numeric_tab_id: tab ? tab.id : undefined,
      tab_id: currentPendingHold.tab_id,
      tab_origin: tabOrigin,
      approval_nonce: currentPendingHold.approval_nonce,
      action_sha256: currentPendingHold.action_sha256,
      approved_by: "sidepanel_human_operator"
    });
    renderPendingHold(null);
    if (!res.ok) {
      showStatusMessage(res.error || "Approval nonce rejected.", "warning");
    } else {
      showStatusMessage(
        `Approved and released once. Receipt sha256:${res.audit_receipt ? res.audit_receipt.receipt_sha256.slice(0, 16) : "ok"}`,
        "info"
      );
    }
    await refreshAuditReceipts();
  });

  btnRejectHold.addEventListener("click", async () => {
    if (!currentPendingHold) {
      return;
    }
    const tab = await getActiveTab();
    await sendRuntimeMessage({
      type: "CZ_REJECT_ACTION",
      numeric_tab_id: tab ? tab.id : undefined,
      approval_nonce: currentPendingHold.approval_nonce
    });
    renderPendingHold(null);
    showStatusMessage("Pending action rejected and nonce invalidated.", "info");
    await refreshAuditReceipts();
  });

  btnRefreshAudit.addEventListener("click", () => refreshHealthAndPolicy());

  refreshHealthAndPolicy();
})();
