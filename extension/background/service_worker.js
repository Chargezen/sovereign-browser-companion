"use strict";

/**
 * Chargezen Sovereign Browser Companion — Manifest V3 Background Service Worker
 *
 * Responsibilities:
 *  1. Load MDM enterprise policy from `chrome.storage.managed` with safe local pairing fallback.
 *  2. Enforce loopback-only (`http://127.0.0.1:<port>`) or Native Messaging (`com.chargezen.sovereign_bridge`)
 *     communication — zero cloud DOM or clipboard egress.
 *  3. Fail closed whenever `cz-browser-bridge` is offline and `fail_closed_private !== false`.
 *  4. Immediately purge pending `HOLD_FOR_HUMAN_OK` approval nonces on `chrome.tabs.onUpdated`
 *     URL/origin changes and notify `cz-browser-bridge` (`/v1/companion/tab-navigated`).
 */

const NATIVE_HOST_NAME = "com.chargezen.sovereign_bridge";

const DEFAULT_POLICY = Object.freeze({
  tenant_id: "tenant_local_default",
  msp_org_id: "msp_local_default",
  bridge_url: "http://127.0.0.1:43119",
  bridge_token: "",
  transport_mode: "loopback_http",
  shadow_ai_domains: [
    "chatgpt.com",
    "claude.ai",
    "perplexity.ai",
    "gemini.google.com",
    "copilot.microsoft.com"
  ],
  allowed_portal_origins: [],
  fail_closed_private: true,
  psa_alert_sink: "connectwise_manage"
});

// Single-threaded MV3 worker state (zero locks per CK-1).
const tabOriginById = new Map();
const pendingHoldByTabId = new Map();

function parseSafeOrigin(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl) {
    return "";
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.origin;
    }
    return "";
  } catch (_err) {
    return "";
  }
}

function isStrictLoopbackBridgeUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl) {
    return false;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "http:" && parsed.hostname === "127.0.0.1";
  } catch (_err) {
    return false;
  }
}

async function loadEffectivePolicy() {
  let managed = {};
  let local = {};
  try {
    if (chrome.storage && chrome.storage.managed) {
      managed = (await chrome.storage.managed.get(null)) || {};
    }
  } catch (_err) {
    managed = {};
  }
  try {
    if (chrome.storage && chrome.storage.local) {
      local = (await chrome.storage.local.get(["cz_local_policy", "cz_bridge_token"])) || {};
    }
  } catch (_err) {
    local = {};
  }

  const localPolicy = (local && typeof local.cz_local_policy === "object" && local.cz_local_policy) || {};
  const merged = {
    ...DEFAULT_POLICY,
    ...localPolicy,
    ...managed
  };
  if (!merged.bridge_token && typeof local.cz_bridge_token === "string" && local.cz_bridge_token) {
    merged.bridge_token = local.cz_bridge_token;
  }
  merged.managed_enforced = Object.keys(managed).length > 0;
  return merged;
}

async function callBridge(policy, routePath, method, payload, nativeAction) {
  if (policy.transport_mode === "native_messaging") {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendNativeMessage(
        NATIVE_HOST_NAME,
        {
          action: nativeAction,
          bridge_token: policy.bridge_token,
          extension_origin: `chrome-extension://${chrome.runtime.id}`,
          payload: payload || {}
        },
        (response) => {
          if (chrome.runtime.lastError) {
            reject(new Error(chrome.runtime.lastError.message || "Native host unreachable"));
            return;
          }
          resolve({ ok: Boolean(response && response.ok !== false), status: 200, data: response || {} });
        }
      );
    });
  }

  if (!isStrictLoopbackBridgeUrl(policy.bridge_url)) {
    throw new Error("Refusing non-loopback bridge_url; cz-browser-bridge requires http://127.0.0.1.");
  }
  if (!policy.bridge_token || policy.bridge_token.length < 32) {
    throw new Error("Missing 256-bit X-Chargezen-Bridge-Token pairing credential (fail-closed).");
  }

  const baseUrl = policy.bridge_url.replace(/\/+$/, "");
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const init = {
      method,
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Chargezen-Bridge-Token": policy.bridge_token
      },
      signal: controller.signal
    };
    if (method !== "GET" && payload !== undefined) {
      init.body = JSON.stringify(payload);
    }
    const resp = await fetch(`${baseUrl}${routePath}`, init);
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, data };
  } finally {
    clearTimeout(timer);
  }
}

async function invalidateTabNoncesOnNavigation(tabId, newUrl, reason) {
  const nextOrigin = parseSafeOrigin(newUrl);
  const prevOrigin = tabOriginById.get(tabId) || "";
  if (nextOrigin) {
    tabOriginById.set(tabId, nextOrigin);
  }
  const hadPending = pendingHoldByTabId.has(tabId);
  const originChanged = Boolean(prevOrigin && nextOrigin && prevOrigin !== nextOrigin);
  if (!hadPending && !originChanged) {
    return;
  }

  pendingHoldByTabId.delete(tabId);
  const policy = await loadEffectivePolicy();
  try {
    await callBridge(
      policy,
      "/v1/companion/tab-navigated",
      "POST",
      {
        tenant_id: policy.tenant_id,
        msp_org_id: policy.msp_org_id,
        tab_id: String(tabId),
        previous_origin: prevOrigin,
        new_origin: nextOrigin || "about:blank",
        reason: reason || "tab_url_updated"
      },
      "tab_navigated"
    );
  } catch (_err) {
    // Local pendingHoldByTabId is already cleared fail-closed even if daemon is offline.
  }
}

chrome.runtime.onInstalled.addListener(() => {
  if (chrome.sidePanel && chrome.sidePanel.setPanelBehavior) {
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const candidateUrl = changeInfo.url || (changeInfo.status === "loading" && tab ? tab.url : "");
  if (candidateUrl) {
    invalidateTabNoncesOnNavigation(tabId, candidateUrl, "chrome_tabs_on_updated");
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  const prevOrigin = tabOriginById.get(tabId) || "";
  tabOriginById.delete(tabId);
  if (pendingHoldByTabId.has(tabId)) {
    pendingHoldByTabId.delete(tabId);
    loadEffectivePolicy()
      .then((policy) =>
        callBridge(
          policy,
          "/v1/companion/tab-navigated",
          "POST",
          {
            tenant_id: policy.tenant_id,
            msp_org_id: policy.msp_org_id,
            tab_id: String(tabId),
            previous_origin: prevOrigin,
            new_origin: "tab://closed",
            reason: "chrome_tabs_on_removed"
          },
          "tab_navigated"
        )
      )
      .catch(() => {});
  }
});

async function handleRuntimeMessage(message, sender) {
  const msgType = message && message.type;
  const policy = await loadEffectivePolicy();
  const senderTabId =
    (message && message.tab_id) ||
    (sender && sender.tab && sender.tab.id ? String(sender.tab.id) : "active_tab");
  const numericTabId = sender && sender.tab && typeof sender.tab.id === "number" ? sender.tab.id : null;

  if (msgType === "CZ_GET_CONTENT_POLICY") {
    return {
      ok: true,
      policy: {
        tenant_id: policy.tenant_id,
        msp_org_id: policy.msp_org_id,
        shadow_ai_domains: policy.shadow_ai_domains,
        allowed_portal_origins: policy.allowed_portal_origins,
        fail_closed_private: policy.fail_closed_private
      }
    };
  }

  if (msgType === "CZ_SAVE_LOCAL_PAIRING") {
    if (policy.managed_enforced) {
      return { ok: false, error: "Managed MDM policy is active; pairing settings are locked by administrator." };
    }
    const token = String(message.bridge_token || "").trim();
    const bridgeUrl = String(message.bridge_url || policy.bridge_url).trim();
    if (!isStrictLoopbackBridgeUrl(bridgeUrl)) {
      return { ok: false, error: "Bridge URL must bind to http://127.0.0.1:<port>." };
    }
    await chrome.storage.local.set({
      cz_bridge_token: token,
      cz_local_policy: {
        tenant_id: String(message.tenant_id || policy.tenant_id).trim(),
        msp_org_id: String(message.msp_org_id || policy.msp_org_id).trim(),
        bridge_url: bridgeUrl
      }
    });
    return { ok: true };
  }

  if (msgType === "CZ_GET_POLICY_AND_HEALTH") {
    const activePending =
      message.active_tab_id !== undefined
        ? pendingHoldByTabId.get(Number(message.active_tab_id)) || null
        : null;
    try {
      const res = await callBridge(policy, "/healthz", "GET", undefined, "healthz");
      return {
        ok: res.ok,
        bridge_online: res.ok,
        health: res.data,
        pending_hold: activePending,
        policy: {
          tenant_id: policy.tenant_id,
          msp_org_id: policy.msp_org_id,
          bridge_url: policy.bridge_url,
          transport_mode: policy.transport_mode,
          shadow_ai_domains: policy.shadow_ai_domains,
          allowed_portal_origins: policy.allowed_portal_origins,
          fail_closed_private: policy.fail_closed_private,
          psa_alert_sink: policy.psa_alert_sink,
          managed_enforced: policy.managed_enforced,
          has_token: Boolean(policy.bridge_token && policy.bridge_token.length >= 32)
        }
      };
    } catch (err) {
      return {
        ok: false,
        bridge_online: false,
        error: err.message || "Bridge unreachable",
        pending_hold: activePending,
        policy: {
          tenant_id: policy.tenant_id,
          msp_org_id: policy.msp_org_id,
          bridge_url: policy.bridge_url,
          transport_mode: policy.transport_mode,
          shadow_ai_domains: policy.shadow_ai_domains,
          allowed_portal_origins: policy.allowed_portal_origins,
          fail_closed_private: policy.fail_closed_private,
          psa_alert_sink: policy.psa_alert_sink,
          managed_enforced: policy.managed_enforced,
          has_token: Boolean(policy.bridge_token && policy.bridge_token.length >= 32)
        }
      };
    }
  }

  if (msgType === "CZ_OPEN_SIDEPANEL") {
    if (chrome.sidePanel && chrome.sidePanel.open && sender && sender.tab) {
      await chrome.sidePanel.open({ tabId: sender.tab.id });
      return { ok: true };
    }
    return { ok: false, error: "Side panel API requires an active tab gesture." };
  }

  if (msgType === "CZ_DLP_CHECK") {
    try {
      const res = await callBridge(
        policy,
        "/v1/companion/dlp-check",
        "POST",
        {
          tenant_id: policy.tenant_id,
          msp_org_id: policy.msp_org_id,
          tab_id: String(senderTabId),
          target_origin: String(message.target_origin || ""),
          target_domain: String(message.target_domain || ""),
          event_kind: String(message.event_kind || "paste"),
          text: String(message.text || ""),
          shadow_ai_domains: policy.shadow_ai_domains
        },
        "dlp_check"
      );
      if (!res.ok) {
        return {
          ok: false,
          allowed: false,
          decision: "BLOCK_FAIL_CLOSED",
          detected_categories: ["BRIDGE_POLICY_DENIED"],
          user_notice: (res.data && res.data.user_notice) || "Paste blocked by local sovereign policy gate."
        };
      }
      return { ok: true, ...res.data };
    } catch (err) {
      if (policy.fail_closed_private !== false) {
        return {
          ok: false,
          allowed: false,
          decision: "BLOCK_FAIL_CLOSED",
          detected_categories: ["BRIDGE_OFFLINE_FAIL_CLOSED"],
          user_notice: `Paste blocked fail-closed: local cz-browser-bridge unreachable (${err.message}).`
        };
      }
      return { ok: true, allowed: true, decision: "ALLOW_FAIL_OPEN_DISABLED" };
    }
  }

  if (msgType === "CZ_PLAN_PORTAL_ACTION") {
    const targetTabNum =
      typeof message.numeric_tab_id === "number" ? message.numeric_tab_id : numericTabId;
    const tabOrigin = String(message.tab_origin || "");
    if (targetTabNum !== null && tabOrigin) {
      tabOriginById.set(targetTabNum, tabOrigin);
    }
    try {
      const res = await callBridge(
        policy,
        "/v1/companion/plan-portal-action",
        "POST",
        {
          tenant_id: policy.tenant_id,
          msp_org_id: policy.msp_org_id,
          actor_user_id: String(message.actor_user_id || "msp_operator"),
          actor_roles: message.actor_roles || ["msp_technician"],
          tab_id: String(targetTabNum !== null ? targetTabNum : senderTabId),
          tab_origin: tabOrigin,
          mode: String(message.mode || "auto_draft_form"),
          page_descriptor: message.page_descriptor || {},
          company_brain_facts: message.company_brain_facts || {},
          allowed_portal_origins: policy.allowed_portal_origins
        },
        "plan_portal_action"
      );
      if (!res.ok) {
        return {
          ok: false,
          status: "BLOCKED_FAIL_CLOSED",
          error: (res.data && res.data.error) || `Bridge returned HTTP ${res.status}`
        };
      }
      if (targetTabNum !== null) {
        if (res.data && res.data.pending_hold_action) {
          pendingHoldByTabId.set(targetTabNum, {
            ...res.data.pending_hold_action,
            tab_id: String(targetTabNum),
            tab_origin: tabOrigin
          });
        } else {
          pendingHoldByTabId.delete(targetTabNum);
        }
      }
      return { ok: true, ...res.data };
    } catch (err) {
      return {
        ok: false,
        status: "BLOCKED_FAIL_CLOSED",
        error: `Local cz-browser-bridge unreachable (fail-closed): ${err.message}`
      };
    }
  }

  if (msgType === "CZ_APPROVE_ACTION") {
    const targetTabNum =
      typeof message.numeric_tab_id === "number" ? message.numeric_tab_id : numericTabId;
    const tabIdStr = String(targetTabNum !== null ? targetTabNum : message.tab_id || senderTabId);
    const currentOrigin = String(message.tab_origin || (targetTabNum !== null ? tabOriginById.get(targetTabNum) || "" : ""));
    try {
      const res = await callBridge(
        policy,
        "/v1/companion/approve-action",
        "POST",
        {
          tenant_id: policy.tenant_id,
          msp_org_id: policy.msp_org_id,
          tab_id: tabIdStr,
          tab_origin: currentOrigin,
          approval_nonce: String(message.approval_nonce || ""),
          action_sha256: String(message.action_sha256 || ""),
          approved_by: String(message.approved_by || "signed_in_human_tab_owner")
        },
        "approve_action"
      );
      if (targetTabNum !== null) {
        pendingHoldByTabId.delete(targetTabNum);
      }
      if (!res.ok || !res.data || !res.data.approved) {
        return {
          ok: false,
          approved: false,
          status: res.status,
          error: (res.data && res.data.error) || "Approval nonce rejected by cz-browser-bridge."
        };
      }
      if (targetTabNum !== null && chrome.tabs && chrome.tabs.sendMessage) {
        await chrome.tabs
          .sendMessage(targetTabNum, {
            type: "CZ_EXECUTE_APPROVED_ACTION",
            tab_origin: currentOrigin,
            action_sha256: res.data.action_sha256,
            release_action: res.data.release_action,
            audit_receipt: res.data.audit_receipt
          })
          .catch(() => {});
      }
      return { ok: true, ...res.data };
    } catch (err) {
      return {
        ok: false,
        approved: false,
        error: `Approval failed closed (bridge unreachable): ${err.message}`
      };
    }
  }

  if (msgType === "CZ_REJECT_ACTION") {
    const targetTabNum =
      typeof message.numeric_tab_id === "number" ? message.numeric_tab_id : numericTabId;
    if (targetTabNum !== null) {
      pendingHoldByTabId.delete(targetTabNum);
    }
    try {
      await callBridge(
        policy,
        "/v1/companion/reject-action",
        "POST",
        {
          tenant_id: policy.tenant_id,
          tab_id: String(targetTabNum !== null ? targetTabNum : message.tab_id || senderTabId),
          approval_nonce: String(message.approval_nonce || ""),
          reason: "human_operator_rejected"
        },
        "reject_action"
      );
    } catch (_err) {
      // Nonce already purged locally.
    }
    if (targetTabNum !== null && chrome.tabs && chrome.tabs.sendMessage) {
      await chrome.tabs.sendMessage(targetTabNum, { type: "CZ_CLEAR_HOLD_BANNER" }).catch(() => {});
    }
    return { ok: true, rejected: true };
  }

  if (msgType === "CZ_GET_AUDIT_LOG") {
    try {
      const res = await callBridge(
        policy,
        `/v1/companion/audit-log?tenant_id=${encodeURIComponent(policy.tenant_id)}&limit=25`,
        "GET",
        undefined,
        "audit_log"
      );
      return { ok: res.ok, ...(res.data || {}) };
    } catch (err) {
      return { ok: false, entries: [], error: err.message };
    }
  }

  return { ok: false, error: `Unsupported runtime message type: ${String(msgType)}` };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleRuntimeMessage(message, sender)
    .then((result) => sendResponse(result))
    .catch((err) =>
      sendResponse({
        ok: false,
        error: err && err.message ? err.message : "Unhandled companion service worker error"
      })
    );
  return true;
});
