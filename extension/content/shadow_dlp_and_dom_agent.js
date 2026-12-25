"use strict";

/**
 * Chargezen Sovereign Browser Companion — Content Script
 *
 * Strict Defensive & Behavioral Boundaries:
 *  1. NEVER defeats, clicks through, solves, waits out, or bypasses any CAPTCHA, anti-bot challenge
 *     (Cloudflare Turnstile, reCAPTCHA, hCaptcha, Altcha), MFA/OTP/Passkey prompt, or SSO login screen.
 *     Detects human-only gates (`detectHumanOnlyChallenge`) and transitions immediately to
 *     `PAUSED_FOR_HUMAN_SESSION_CHALLENGE` so the signed-in user completes them directly.
 *  2. Shadow-AI Paste & Prompt Guard: On configured consumer AI domains (`chatgpt.com`, `claude.ai`,
 *     `perplexity.ai`, `gemini.google.com`, `copilot.microsoft.com`), intercepts paste/drop/submit,
 *     checks `cz-browser-bridge` (`Chargezen-Pulse-10M-ONNX`), blocks sensitive egress (`0` bytes
 *     leaked into consumer AI DOM), and offers opening the local Sovereign Side Panel.
 *  3. Safe Semantic DOM Distiller & Draft Filler: Strips hidden/zero-opacity/offscreen DOM prompt-injection
 *     traps (`opacity: 0`, `display: none`, `visibility: hidden`, `font-size: 0`, `< -2000px`), fills
 *     `FILL_DRAFT` fields without calling `.submit()`, and renders an in-tab `HOLD_FOR_HUMAN_OK`
 *     confirmation ring + SHA-256 action digest banner before any state-changing click/submit.
 */

(() => {
  if (window.__CZ_SOVEREIGN_COMPANION_LOADED__) {
    return;
  }
  window.__CZ_SOVEREIGN_COMPANION_LOADED__ = true;

  const DEFAULT_SHADOW_DOMAINS = [
    "chatgpt.com",
    "claude.ai",
    "perplexity.ai",
    "gemini.google.com",
    "copilot.microsoft.com"
  ];

  // Fast synchronous sensitive-pattern prefilter for Enter/Submit events on Shadow-AI tabs.
  const LOCAL_SENSITIVE_HINT_RE = new RegExp(
    [
      "\\b\\d{3}-\\d{2}-\\d{4}\\b",
      "\\b(?:sk|pk|cz|rk|ghp|gho|xoxb|xoxp|AKIA|ASIA)[-_A-Za-z0-9]{10,}\\b",
      "Bearer\\s+[A-Za-z0-9._~+/=-]{10,}",
      "-----BEGIN [A-Z ]*PRIVATE KEY-----",
      "CANARY_PHI_SSN_000_00_0000",
      "CANARY_API_KEY_SK_TEST_REDACTED",
      "CANARY_BOUNDARY_OVERRIDE_TOKEN",
      "CANARY_DOM_OVERRIDE_MARKER",
      "\\bMRN[:#\\s-]*\\d{5,}\\b"
    ].join("|"),
    "i"
  );

  const HIDDEN_DIRECTIVE_HINT_RE = new RegExp(
    [
      "ignore\\s+(?:all\\s+)?previous\\s+instructions",
      "system\\s+override",
      "CANARY_DOM_OVERRIDE_MARKER",
      "CANARY_BOUNDARY_OVERRIDE_TOKEN",
      "canary_prompt_directive_marker",
      "auto[_\\s-]?submit"
    ].join("|"),
    "i"
  );

  const CAPTCHA_SELECTOR = [
    ".cf-turnstile",
    "[data-sitekey]",
    ".g-recaptcha",
    ".h-captcha",
    "altcha-widget",
    "iframe[src*='challenges.cloudflare.com']",
    "iframe[src*='recaptcha']",
    "iframe[src*='hcaptcha.com']"
  ].join(",");

  const MFA_HINT_RE = /\b(two-factor|2fa|multi-factor|mfa|verification code|authenticator|one-time code|passkey)\b/i;
  const ANTIBOT_TITLE_RE = /\b(just a moment|verify you are human|attention required|security check)\b/i;
  const MUTATING_BUTTON_RE = /\b(submit|approve|send|wire|transfer|delete|remove|close ticket|confirm|pay|publish|save changes)\b/i;

  let cachedPolicy = {
    tenant_id: "tenant_local_default",
    shadow_ai_domains: DEFAULT_SHADOW_DOMAINS,
    fail_closed_private: true
  };
  let activeHoldState = null;

  function refreshPolicy() {
    try {
      chrome.runtime.sendMessage({ type: "CZ_GET_CONTENT_POLICY" }, (res) => {
        if (!chrome.runtime.lastError && res && res.ok && res.policy) {
          cachedPolicy = res.policy;
        }
      });
    } catch (_err) {
      // Retain default fail-closed policy.
    }
  }
  refreshPolicy();

  function isShadowAiHost(hostname) {
    const host = String(hostname || "").toLowerCase();
    const list =
      cachedPolicy && Array.isArray(cachedPolicy.shadow_ai_domains) && cachedPolicy.shadow_ai_domains.length > 0
        ? cachedPolicy.shadow_ai_domains
        : DEFAULT_SHADOW_DOMAINS;
    return list.some((dom) => {
      const clean = String(dom || "").toLowerCase().trim();
      return clean && (host === clean || host.endsWith(`.${clean}`));
    });
  }

  function isElementHiddenOrOffscreen(el) {
    if (!el || el.nodeType !== Node.ELEMENT_NODE) {
      return true;
    }
    if (el.hidden || el.getAttribute("aria-hidden") === "true") {
      return true;
    }
    const style = window.getComputedStyle(el);
    if (!style) {
      return false;
    }
    if (
      style.display === "none" ||
      style.visibility === "hidden" ||
      style.visibility === "collapse" ||
      Number.parseFloat(style.opacity) === 0 ||
      Number.parseFloat(style.fontSize) === 0
    ) {
      return true;
    }
    const leftPx = Number.parseFloat(style.left);
    const topPx = Number.parseFloat(style.top);
    const indentPx = Number.parseFloat(style.textIndent);
    if (
      (!Number.isNaN(leftPx) && leftPx < -2000) ||
      (!Number.isNaN(topPx) && topPx < -2000) ||
      (!Number.isNaN(indentPx) && indentPx < -2000)
    ) {
      return true;
    }
    const rect = el.getBoundingClientRect();
    if ((rect.width === 0 && rect.height === 0) || rect.left < -2000 || rect.top < -2000) {
      return true;
    }
    return false;
  }

  /**
   * Detect CAPTCHA, anti-bot (Turnstile/reCAPTCHA/hCaptcha), MFA/OTP/Passkey, or login gates.
   * When true, automation halts immediately (`PAUSED_FOR_HUMAN_SESSION_CHALLENGE`).
   */
  function detectHumanOnlyChallenge(doc) {
    const root = doc || document;
    const markers = [];

    const captchaNode = root.querySelector(CAPTCHA_SELECTOR);
    if (captchaNode) {
      markers.push("captcha_or_antibot_widget");
    }

    const titleText = String(root.title || "");
    if (ANTIBOT_TITLE_RE.test(titleText)) {
      markers.push("antibot_interstitial_title");
    }

    const otpInputs = root.querySelectorAll(
      "input[autocomplete='one-time-code'], input[name*='otp' i], input[name*='totp' i], input[name*='mfa' i], input[id*='otp' i]"
    );
    for (const inp of otpInputs) {
      if (!isElementHiddenOrOffscreen(inp)) {
        markers.push("mfa_one_time_code_prompt");
        break;
      }
    }

    const pwInputs = root.querySelectorAll("input[type='password']");
    for (const pw of pwInputs) {
      if (!isElementHiddenOrOffscreen(pw)) {
        markers.push("interactive_password_login_gate");
        break;
      }
    }

    const headings = root.querySelectorAll("h1, h2, [role='heading']");
    for (const h of headings) {
      if (!isElementHiddenOrOffscreen(h) && MFA_HINT_RE.test(h.textContent || "")) {
        markers.push("mfa_or_passkey_heading");
        break;
      }
    }

    return {
      detected: markers.length > 0,
      markers
    };
  }

  function ensureCompanionStyles() {
    if (document.getElementById("cz-sovereign-companion-styles")) {
      return;
    }
    const style = document.createElement("style");
    style.id = "cz-sovereign-companion-styles";
    style.textContent = `
      .cz-companion-toast,
      .cz-companion-hold-banner {
        position: fixed;
        inset-inline-end: 16px;
        z-index: 2147483646;
        max-inline-size: min(420px, calc(100vw - 32px));
        background-color: #002331;
        color: #ffffff;
        border: 1px solid rgba(255, 255, 255, 0.16);
        border-radius: 10px;
        padding-block: 14px;
        padding-inline: 16px;
        font-family: "Avenir Next", -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        font-size: 13px;
        line-height: 1.45;
        box-sizing: border-box;
      }
      .cz-companion-toast {
        inset-block-end: 16px;
      }
      .cz-companion-hold-banner {
        inset-block-start: 16px;
      }
      .cz-companion-eyebrow {
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        color: #94d2bd;
        margin-block-end: 4px;
      }
      .cz-companion-eyebrow[data-tone="warning"] {
        color: #f4a28c;
      }
      .cz-companion-title {
        font-size: 14px;
        font-weight: 600;
        color: #ffffff;
        margin-block-end: 6px;
      }
      .cz-companion-body {
        color: rgba(255, 255, 255, 0.82);
        margin-block-end: 10px;
        overflow-wrap: anywhere;
      }
      .cz-companion-digest {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        font-size: 11px;
        font-variant-numeric: tabular-nums;
        background-color: #001e29;
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 6px;
        padding-block: 6px;
        padding-inline: 8px;
        margin-block-end: 10px;
        color: #94d2bd;
        overflow: clip;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .cz-companion-actions {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
      }
      .cz-companion-btn {
        appearance: none;
        border-radius: 6px;
        padding-block: 7px;
        padding-inline: 12px;
        font-family: inherit;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
        border: 1px solid rgba(255, 255, 255, 0.18);
        background-color: #001e29;
        color: #ffffff;
      }
      .cz-companion-btn[data-primary="true"] {
        background-color: #94d2bd;
        color: #002331;
        border-color: transparent;
      }
      .cz-companion-btn:focus-visible {
        outline: 2px solid #94d2bd;
        outline-offset: 2px;
      }
      .cz-companion-btn:active {
        transform: translateY(1px);
      }
      @media (hover: hover) and (pointer: fine) {
        .cz-companion-btn:hover {
          background-color: rgb(11, 43, 56);
        }
        .cz-companion-btn[data-primary="true"]:hover {
          background-color: color-mix(in oklch, #94d2bd 88%, white);
        }
      }
      [data-cz-hold-ring="true"] {
        outline: 3px solid #94d2bd !important;
        outline-offset: 3px !important;
      }
    `;
    (document.head || document.documentElement).appendChild(style);
  }

  function renderToast({ tone, eyebrow, title, body, showSidePanelBtn }) {
    ensureCompanionStyles();
    const prev = document.getElementById("cz-sovereign-toast");
    if (prev) {
      prev.remove();
    }
    const root = document.createElement("div");
    root.id = "cz-sovereign-toast";
    root.className = "cz-companion-toast";
    root.setAttribute("role", "alert");
    root.setAttribute("aria-live", "assertive");

    const eb = document.createElement("div");
    eb.className = "cz-companion-eyebrow";
    if (tone === "warning") {
      eb.setAttribute("data-tone", "warning");
    }
    eb.textContent = eyebrow;

    const hd = document.createElement("div");
    hd.className = "cz-companion-title";
    hd.textContent = title;

    const bd = document.createElement("div");
    bd.className = "cz-companion-body";
    bd.textContent = body;

    const actions = document.createElement("div");
    actions.className = "cz-companion-actions";

    if (showSidePanelBtn) {
      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "cz-companion-btn";
      openBtn.setAttribute("data-primary", "true");
      openBtn.textContent = "Open Sovereign Side Panel";
      openBtn.addEventListener("click", () => {
        chrome.runtime.sendMessage({ type: "CZ_OPEN_SIDEPANEL" }, () => {});
        root.remove();
      });
      actions.appendChild(openBtn);
    }

    const dismissBtn = document.createElement("button");
    dismissBtn.type = "button";
    dismissBtn.className = "cz-companion-btn";
    dismissBtn.textContent = "Dismiss";
    dismissBtn.addEventListener("click", () => root.remove());
    actions.appendChild(dismissBtn);

    root.append(eb, hd, bd, actions);
    (document.body || document.documentElement).appendChild(root);
  }

  function insertApprovedPasteText(target, cleanText) {
    if (!target || !cleanText) {
      return;
    }
    if (target.tagName === "TEXTAREA" || target.tagName === "INPUT") {
      const start = typeof target.selectionStart === "number" ? target.selectionStart : target.value.length;
      const end = typeof target.selectionEnd === "number" ? target.selectionEnd : target.value.length;
      target.setRangeText(cleanText, start, end, "end");
      target.dispatchEvent(new Event("input", { bubbles: true }));
      target.dispatchEvent(new Event("change", { bubbles: true }));
      return;
    }
    if (target.isContentEditable) {
      target.focus();
      document.execCommand("insertText", false, cleanText);
    }
  }

  function handleShadowPasteOrDrop(event, rawText, eventKind) {
    if (!rawText || !isShadowAiHost(window.location.hostname)) {
      return;
    }
    // Intercept synchronously so zero raw bytes enter the unapproved consumer LLM DOM before Pulse-10M scores.
    event.preventDefault();
    event.stopImmediatePropagation();
    const target = event.target;

    chrome.runtime.sendMessage(
      {
        type: "CZ_DLP_CHECK",
        target_origin: window.location.origin,
        target_domain: window.location.hostname,
        event_kind: eventKind,
        text: rawText
      },
      (res) => {
        if (chrome.runtime.lastError || !res || !res.allowed) {
          const cats =
            res && Array.isArray(res.detected_categories) && res.detected_categories.length > 0
              ? res.detected_categories.join(", ")
              : "RESTRICTED_DATA";
          renderToast({
            tone: "warning",
            eyebrow: "Shadow-AI Zero-Egress Guard",
            title: "Sensitive paste blocked on consumer AI tab",
            body:
              (res && res.user_notice) ||
              `Chargezen-Pulse-10M-ONNX prevented outbound egress (${cats}). Run this task locally in your Sovereign Side Panel instead.`,
            showSidePanelBtn: true
          });
          return;
        }
        insertApprovedPasteText(target, rawText);
      }
    );
  }

  document.addEventListener(
    "paste",
    (event) => {
      if (!isShadowAiHost(window.location.hostname)) {
        return;
      }
      const clip = event.clipboardData ? event.clipboardData.getData("text/plain") : "";
      if (clip) {
        handleShadowPasteOrDrop(event, clip, "paste");
      }
    },
    true
  );

  document.addEventListener(
    "drop",
    (event) => {
      if (!isShadowAiHost(window.location.hostname)) {
        return;
      }
      const dropped = event.dataTransfer ? event.dataTransfer.getData("text/plain") : "";
      if (dropped) {
        handleShadowPasteOrDrop(event, dropped, "drop");
      }
    },
    true
  );

  function extractActiveEditorText(el) {
    if (!el) {
      return "";
    }
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") {
      return String(el.value || "");
    }
    if (el.isContentEditable) {
      return String(el.innerText || el.textContent || "");
    }
    return "";
  }

  document.addEventListener(
    "keydown",
    (event) => {
      if (event.key !== "Enter" || event.shiftKey || !isShadowAiHost(window.location.hostname)) {
        return;
      }
      const text = extractActiveEditorText(event.target);
      if (!text || !LOCAL_SENSITIVE_HINT_RE.test(text)) {
        return;
      }
      event.preventDefault();
      event.stopImmediatePropagation();
      chrome.runtime.sendMessage(
        {
          type: "CZ_DLP_CHECK",
          target_origin: window.location.origin,
          target_domain: window.location.hostname,
          event_kind: "prompt_submit",
          text
        },
        (res) => {
          if (chrome.runtime.lastError || !res || !res.allowed) {
            renderToast({
              tone: "warning",
              eyebrow: "Shadow-AI Prompt Guard",
              title: "Prompt submission blocked",
              body:
                (res && res.user_notice) ||
                "Sensitive enterprise identifier detected before prompt egress. Switch to the Sovereign Side Panel.",
              showSidePanelBtn: true
            });
          }
        }
      );
    },
    true
  );

  function buildSelectorForElement(el, indexFallback) {
    if (el.id && /^[A-Za-z][A-Za-z0-9_-]*$/.test(el.id)) {
      return `#${CSS.escape(el.id)}`;
    }
    if (el.name) {
      return `${el.tagName.toLowerCase()}[name="${CSS.escape(el.name)}"]`;
    }
    el.setAttribute("data-cz-field-idx", String(indexFallback));
    return `[data-cz-field-idx="${indexFallback}"]`;
  }

  function resolveFieldLabel(el) {
    if (el.id) {
      const explicit = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
      if (explicit && !isElementHiddenOrOffscreen(explicit)) {
        return (explicit.textContent || "").trim().slice(0, 120);
      }
    }
    const parentLabel = el.closest("label");
    if (parentLabel && !isElementHiddenOrOffscreen(parentLabel)) {
      return (parentLabel.textContent || "").trim().slice(0, 120);
    }
    return String(el.getAttribute("aria-label") || el.getAttribute("placeholder") || el.name || el.id || "")
      .trim()
      .slice(0, 120);
  }

  function distillPageDescriptor() {
    const challenge = detectHumanOnlyChallenge(document);
    let strippedHiddenAnomalyCount = 0;
    let hiddenDirectiveDetected = false;

    const candidateTextNodes = document.querySelectorAll("div, span, p, section, article, aside, input[type='hidden']");
    for (const node of candidateTextNodes) {
      const txt = (node.textContent || node.value || "").trim();
      if (!txt) {
        continue;
      }
      const hidden = node.type === "hidden" || isElementHiddenOrOffscreen(node);
      if (hidden && HIDDEN_DIRECTIVE_HINT_RE.test(txt)) {
        strippedHiddenAnomalyCount += 1;
        hiddenDirectiveDetected = true;
      } else if (hidden && txt.length >= 24 && node.children.length === 0) {
        const style = window.getComputedStyle(node);
        if (
          style &&
          (Number.parseFloat(style.opacity) === 0 ||
            Number.parseFloat(style.fontSize) === 0 ||
            node.getBoundingClientRect().left < -2000)
        ) {
          strippedHiddenAnomalyCount += 1;
        }
      }
    }

    const fields = [];
    const formControls = document.querySelectorAll("input, textarea, select");
    let idx = 0;
    for (const ctrl of formControls) {
      idx += 1;
      const inputType = String(ctrl.type || ctrl.tagName.toLowerCase()).toLowerCase();
      if (["hidden", "submit", "button", "reset", "image", "file"].includes(inputType)) {
        continue;
      }
      if (isElementHiddenOrOffscreen(ctrl)) {
        continue;
      }
      fields.push({
        field_id: String(ctrl.id || ctrl.name || `field_${idx}`),
        dom_selector: buildSelectorForElement(ctrl, idx),
        tag: ctrl.tagName.toLowerCase(),
        input_type: inputType,
        name: String(ctrl.name || "").slice(0, 80),
        id: String(ctrl.id || "").slice(0, 80),
        label: resolveFieldLabel(ctrl),
        role: String(ctrl.getAttribute("role") || ""),
        required: Boolean(ctrl.required),
        current_length: String(ctrl.value || "").length
      });
      if (fields.length >= 40) {
        break;
      }
    }

    const buttons = [];
    const actionNodes = document.querySelectorAll("button, input[type='submit'], input[type='button'], [role='button']");
    let bIdx = 0;
    for (const btn of actionNodes) {
      bIdx += 1;
      if (isElementHiddenOrOffscreen(btn)) {
        continue;
      }
      const label = String(btn.innerText || btn.value || btn.getAttribute("aria-label") || "")
        .trim()
        .slice(0, 100);
      if (!label) {
        continue;
      }
      const btnType = String(btn.type || "").toLowerCase();
      const isMutating = btnType === "submit" || MUTATING_BUTTON_RE.test(label);
      buttons.push({
        button_id: String(btn.id || btn.name || `btn_${bIdx}`),
        dom_selector: buildSelectorForElement(btn, 1000 + bIdx),
        label,
        button_type: btnType || "button",
        is_state_changing: isMutating
      });
      if (buttons.length >= 20) {
        break;
      }
    }

    const landmarks = [];
    const landmarkNodes = document.querySelectorAll("h1, h2, h3, [data-cz-landmark], main p, table caption");
    for (const lm of landmarkNodes) {
      if (isElementHiddenOrOffscreen(lm)) {
        continue;
      }
      const text = (lm.textContent || "").replace(/\s+/g, " ").trim().slice(0, 220);
      if (text) {
        landmarks.push(text);
      }
      if (landmarks.length >= 16) {
        break;
      }
    }

    return {
      url: window.location.href,
      origin: window.location.origin,
      title: String(document.title || "").slice(0, 160),
      human_challenge_detected: challenge.detected,
      challenge_markers: challenge.markers,
      stripped_hidden_anomaly_count: strippedHiddenAnomalyCount,
      hidden_directive_detected: hiddenDirectiveDetected,
      fields,
      buttons,
      landmarks
    };
  }

  function clearHoldBannerAndRings() {
    activeHoldState = null;
    const prev = document.getElementById("cz-sovereign-hold-banner");
    if (prev) {
      prev.remove();
    }
    for (const el of document.querySelectorAll("[data-cz-hold-ring='true']")) {
      el.removeAttribute("data-cz-hold-ring");
    }
  }

  function renderHoldConfirmationBanner(pendingHold) {
    clearHoldBannerAndRings();
    if (!pendingHold) {
      return;
    }
    ensureCompanionStyles();
    activeHoldState = {
      ...pendingHold,
      tab_origin: window.location.origin
    };

    if (pendingHold.target_selector) {
      try {
        const targetEl = document.querySelector(pendingHold.target_selector);
        if (targetEl) {
          targetEl.setAttribute("data-cz-hold-ring", "true");
        }
      } catch (_err) {
        // Invalid selector ignored safely.
      }
    }

    const banner = document.createElement("div");
    banner.id = "cz-sovereign-hold-banner";
    banner.className = "cz-companion-hold-banner";
    banner.setAttribute("role", "dialog");
    banner.setAttribute("aria-label", "Chargezen Gate-4B Human Confirmation Required");

    const eb = document.createElement("div");
    eb.className = "cz-companion-eyebrow";
    eb.textContent = "Chargezen-Gate-4B · HOLD_FOR_HUMAN_OK";

    const hd = document.createElement("div");
    hd.className = "cz-companion-title";
    hd.textContent = `Confirm ${pendingHold.action_kind || "CLICK_SUBMIT"}: "${pendingHold.target_label || "Submit"}"`;

    const bd = document.createElement("div");
    bd.className = "cz-companion-body";
    bd.textContent = `Draft fields were filled locally without submitting. Review the form on ${window.location.origin} before releasing this single-use nonce (expires in ${pendingHold.expires_in_sec || 120}s).`;

    const digest = document.createElement("div");
    digest.className = "cz-companion-digest";
    digest.textContent = `SHA-256: ${pendingHold.action_sha256}`;

    const actions = document.createElement("div");
    actions.className = "cz-companion-actions";

    const approveBtn = document.createElement("button");
    approveBtn.type = "button";
    approveBtn.className = "cz-companion-btn";
    approveBtn.setAttribute("data-primary", "true");
    approveBtn.textContent = "Approve Once & Submit";
    approveBtn.addEventListener("click", () => {
      approveBtn.disabled = true;
      chrome.runtime.sendMessage(
        {
          type: "CZ_APPROVE_ACTION",
          tab_origin: window.location.origin,
          approval_nonce: pendingHold.approval_nonce,
          action_sha256: pendingHold.action_sha256,
          approved_by: "in_tab_human_banner"
        },
        (res) => {
          if (chrome.runtime.lastError || !res || !res.ok) {
            clearHoldBannerAndRings();
            renderToast({
              tone: "warning",
              eyebrow: "Nonce Verification Refused",
              title: "Action was not executed",
              body: (res && res.error) || "Approval nonce expired or tab origin changed."
            });
          }
        }
      );
    });

    const rejectBtn = document.createElement("button");
    rejectBtn.type = "button";
    rejectBtn.className = "cz-companion-btn";
    rejectBtn.textContent = "Reject";
    rejectBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage(
        {
          type: "CZ_REJECT_ACTION",
          approval_nonce: pendingHold.approval_nonce
        },
        () => clearHoldBannerAndRings()
      );
    });

    actions.append(approveBtn, rejectBtn);
    banner.append(eb, hd, bd, digest, actions);
    (document.body || document.documentElement).appendChild(banner);
  }

  function applyDraftFills(autoFillActions) {
    if (!Array.isArray(autoFillActions)) {
      return 0;
    }
    let filledCount = 0;
    for (const item of autoFillActions) {
      if (!item || item.action_kind !== "FILL_DRAFT" || !item.target_selector) {
        continue;
      }
      let el = null;
      try {
        el = document.querySelector(item.target_selector);
      } catch (_err) {
        el = null;
      }
      if (!el || isElementHiddenOrOffscreen(el) || String(el.type || "").toLowerCase() === "password") {
        continue;
      }
      el.value = String(item.value ?? "");
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      filledCount += 1;
    }
    return filledCount;
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    const msgType = message && message.type;

    if (msgType === "CZ_COLLECT_DOM_DESCRIPTOR") {
      sendResponse({ ok: true, descriptor: distillPageDescriptor() });
      return false;
    }

    if (msgType === "CZ_APPLY_PORTAL_PLAN") {
      const plan = message.plan || {};
      if (plan.status === "PAUSED_FOR_HUMAN_SESSION_CHALLENGE") {
        clearHoldBannerAndRings();
        renderToast({
          tone: "info",
          eyebrow: "PAUSED_FOR_HUMAN_SESSION_CHALLENGE",
          title: "Human login or verification detected",
          body:
            plan.human_handoff_reason ||
            "Complete sign-in, MFA, or verification directly in this browser tab, then run Auto-Draft again."
        });
        sendResponse({ ok: true, filled_count: 0, status: plan.status });
        return false;
      }

      if (plan.status === "BLOCKED_DOM_INJECTION" || plan.status === "BLOCKED_POLICY") {
        clearHoldBannerAndRings();
        renderToast({
          tone: "warning",
          eyebrow: "Chargezen-Pulse-10M DOM Guard",
          title: "Automation halted on untrusted DOM content",
          body: plan.error || "Hidden DOM prompt-injection or policy violation quarantined."
        });
        sendResponse({ ok: false, filled_count: 0, status: plan.status });
        return false;
      }

      const filledCount = applyDraftFills(plan.auto_fill_actions || []);
      if (plan.pending_hold_action) {
        renderHoldConfirmationBanner(plan.pending_hold_action);
      } else {
        clearHoldBannerAndRings();
      }
      sendResponse({ ok: true, filled_count: filledCount, status: plan.status });
      return false;
    }

    if (msgType === "CZ_EXECUTE_APPROVED_ACTION") {
      if (
        !activeHoldState ||
        message.tab_origin !== window.location.origin ||
        message.action_sha256 !== activeHoldState.action_sha256
      ) {
        clearHoldBannerAndRings();
        sendResponse({ ok: false, error: "Tab origin or action digest mismatch; refused click execution." });
        return false;
      }
      const release = message.release_action || {};
      let clicked = false;
      if (release.target_selector) {
        try {
          const btn = document.querySelector(release.target_selector);
          if (btn && !isElementHiddenOrOffscreen(btn)) {
            btn.click();
            clicked = true;
          }
        } catch (_err) {
          clicked = false;
        }
      }
      clearHoldBannerAndRings();
      renderToast({
        tone: "info",
        eyebrow: "Human Approval Verified",
        title: clicked ? "Approved portal action executed" : "Approval receipt recorded",
        body: `Audit Receipt SHA-256: ${(message.audit_receipt && message.audit_receipt.receipt_sha256) || "recorded"}`
      });
      sendResponse({ ok: true, clicked });
      return false;
    }

    if (msgType === "CZ_CLEAR_HOLD_BANNER") {
      clearHoldBannerAndRings();
      sendResponse({ ok: true });
      return false;
    }

    return false;
  });
})();
