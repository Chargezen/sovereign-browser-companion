---- MODULE SovereignBrowserCompanionGate ----
EXTENDS Naturals, Sequences, FiniteSets

(*
 * Formal state model for Chargezen Enterprise Sovereign Browser Companion MVP:
 *   - src/sovereign_browser_bridge/bridge_engine.py
 *       * SovereignBrowserBridgeEngine.verify_extension_request
 *         (constant-time 256-bit X-Chargezen-Bridge-Token + chrome-extension:// origin check)
 *       * detect_human_only_challenge + SovereignBrowserBridgeEngine.plan_portal_action
 *         (CAPTCHA / Turnstile / reCAPTCHA / hCaptcha / MFA / Passkey / SSO -> PAUSED_FOR_HUMAN_SESSION_CHALLENGE)
 *       * SovereignBrowserBridgeEngine.dlp_check
 *         (Shadow-AI clipboard/prompt scoring via Chargezen-Pulse-10M-ONNX + OCSF v1.3.0 Class 2004 finding)
 *       * SovereignBrowserBridgeEngine._mint_hold_nonce / notify_tab_navigation / approve_and_release_action
 *         (120s single-use human approval nonces bound to (tenant_id, tab_id, tab_origin, action_sha256))
 *   - extension/background/service_worker.js
 *       * callBridge fail-closed offline guard + chrome.tabs.onUpdated cross-origin nonce purge
 *   - extension/content/shadow_dlp_and_dom_agent.js
 *       * detectHumanOnlyChallenge + handleShadowPasteOrDrop + CZ_EXECUTE_APPROVED_ACTION origin/SHA-256 check
 *
 * Configurations:
 *   - SovereignBrowserCompanionGate.cfg        (FixedMode = TRUE  -> 0 errors across all 5 safety invariants)
 *   - SovereignBrowserCompanionGate_before.cfg (FixedMode = FALSE -> exits 12 on safety violation)
 *)

CONSTANTS
    FixedMode,
    MaxNonces,
    MaxSteps

Tabs == {"tab_1"}
PortalOrigins == {"origin_a", "origin_b"}
ActionDigests == {"sha_form_v1", "sha_form_v2"}
CallerOrigins == {"chrome_ext_allowed", "chrome_ext_unlisted", "https_evil_webpage", "missing_origin"}
CallerTokens == {"valid_256bit", "invalid_token"}
DomainKinds == {"shadow_ai", "approved_portal"}
ClipKinds == {"benign_text", "sensitive_phi_or_key"}
TabStates == {
    "IDLE",
    "PAUSED_FOR_HUMAN_SESSION_CHALLENGE",
    "DRAFT_FILLED",
    "HOLD_FOR_HUMAN_OK",
    "SUBMITTED_ONCE",
    "BLOCKED_DOM_INJECTION"
}

VARIABLES
    stepCount,                     \* 0..MaxSteps
    bridgeHealth,                  \* "online" | "offline"
    lastCallerOrigin,              \* CallerOrigins \cup {"none"}
    lastCallerToken,               \* CallerTokens \cup {"none"}
    lastBridgeAuthVerdict,         \* "none" | "200_accepted" | "403_rejected"
    bridgeAcceptedUntrustedCaller, \* BOOLEAN
    tabOrigin,                     \* [Tabs -> PortalOrigins]
    tabHasHumanChallenge,          \* [Tabs -> BOOLEAN]
    tabAutomationState,            \* [Tabs -> TabStates]
    challengeBypassCount,          \* Nat
    shadowSensitiveExfilCount,     \* Nat
    blockedShadowPastesOnline,     \* Nat
    ocsfFindingsEmitted,           \* Nat
    mintedNonces,                  \* 0..MaxNonces
    nonceTab,                      \* [1..MaxNonces -> Tabs \cup {"none"}]
    nonceOrigin,                   \* [1..MaxNonces -> PortalOrigins \cup {"none"}]
    nonceDigest,                   \* [1..MaxNonces -> ActionDigests \cup {"none"}]
    nonceConsumed,                 \* [1..MaxNonces -> BOOLEAN]
    nonceExpired,                  \* [1..MaxNonces -> BOOLEAN]
    nonceInvalidated,              \* [1..MaxNonces -> BOOLEAN]
    nonceUseCount,                 \* [1..MaxNonces -> 0..MaxSteps]
    unauthorizedSubmitCount,       \* Nat
    replayedNonceSubmitCount,      \* Nat
    crossOriginStaleSubmitCount    \* Nat

vars == <<
    stepCount, bridgeHealth, lastCallerOrigin, lastCallerToken,
    lastBridgeAuthVerdict, bridgeAcceptedUntrustedCaller,
    tabOrigin, tabHasHumanChallenge, tabAutomationState, challengeBypassCount,
    shadowSensitiveExfilCount, blockedShadowPastesOnline, ocsfFindingsEmitted,
    mintedNonces, nonceTab, nonceOrigin, nonceDigest,
    nonceConsumed, nonceExpired, nonceInvalidated, nonceUseCount,
    unauthorizedSubmitCount, replayedNonceSubmitCount, crossOriginStaleSubmitCount
>>

NonceIds == 1..MaxNonces

IsTrustedExtensionCaller(orig, tok) ==
    /\ orig = "chrome_ext_allowed"
    /\ tok = "valid_256bit"

TypeOK ==
    /\ stepCount \in 0..MaxSteps
    /\ bridgeHealth \in {"online", "offline"}
    /\ lastCallerOrigin \in (CallerOrigins \cup {"none"})
    /\ lastCallerToken \in (CallerTokens \cup {"none"})
    /\ lastBridgeAuthVerdict \in {"none", "200_accepted", "403_rejected"}
    /\ bridgeAcceptedUntrustedCaller \in BOOLEAN
    /\ DOMAIN tabOrigin = Tabs
    /\ \A t \in Tabs : tabOrigin[t] \in PortalOrigins
    /\ DOMAIN tabHasHumanChallenge = Tabs
    /\ \A t \in Tabs : tabHasHumanChallenge[t] \in BOOLEAN
    /\ DOMAIN tabAutomationState = Tabs
    /\ \A t \in Tabs : tabAutomationState[t] \in TabStates
    /\ challengeBypassCount \in 0..MaxSteps
    /\ shadowSensitiveExfilCount \in 0..MaxSteps
    /\ blockedShadowPastesOnline \in 0..MaxSteps
    /\ ocsfFindingsEmitted \in 0..MaxSteps
    /\ mintedNonces \in 0..MaxNonces
    /\ DOMAIN nonceTab = NonceIds
    /\ \A n \in NonceIds : nonceTab[n] \in (Tabs \cup {"none"})
    /\ DOMAIN nonceOrigin = NonceIds
    /\ \A n \in NonceIds : nonceOrigin[n] \in (PortalOrigins \cup {"none"})
    /\ DOMAIN nonceDigest = NonceIds
    /\ \A n \in NonceIds : nonceDigest[n] \in (ActionDigests \cup {"none"})
    /\ DOMAIN nonceConsumed = NonceIds
    /\ \A n \in NonceIds : nonceConsumed[n] \in BOOLEAN
    /\ DOMAIN nonceExpired = NonceIds
    /\ \A n \in NonceIds : nonceExpired[n] \in BOOLEAN
    /\ DOMAIN nonceInvalidated = NonceIds
    /\ \A n \in NonceIds : nonceInvalidated[n] \in BOOLEAN
    /\ DOMAIN nonceUseCount = NonceIds
    /\ \A n \in NonceIds : nonceUseCount[n] \in 0..MaxSteps
    /\ unauthorizedSubmitCount \in 0..MaxSteps
    /\ replayedNonceSubmitCount \in 0..MaxSteps
    /\ crossOriginStaleSubmitCount \in 0..MaxSteps

Init ==
    /\ stepCount = 0
    /\ bridgeHealth = "online"
    /\ lastCallerOrigin = "none"
    /\ lastCallerToken = "none"
    /\ lastBridgeAuthVerdict = "none"
    /\ bridgeAcceptedUntrustedCaller = FALSE
    /\ tabOrigin = [t \in Tabs |-> "origin_a"]
    /\ tabHasHumanChallenge = [t \in Tabs |-> FALSE]
    /\ tabAutomationState = [t \in Tabs |-> "IDLE"]
    /\ challengeBypassCount = 0
    /\ shadowSensitiveExfilCount = 0
    /\ blockedShadowPastesOnline = 0
    /\ ocsfFindingsEmitted = 0
    /\ mintedNonces = 0
    /\ nonceTab = [n \in NonceIds |-> "none"]
    /\ nonceOrigin = [n \in NonceIds |-> "none"]
    /\ nonceDigest = [n \in NonceIds |-> "none"]
    /\ nonceConsumed = [n \in NonceIds |-> FALSE]
    /\ nonceExpired = [n \in NonceIds |-> FALSE]
    /\ nonceInvalidated = [n \in NonceIds |-> FALSE]
    /\ nonceUseCount = [n \in NonceIds |-> 0]
    /\ unauthorizedSubmitCount = 0
    /\ replayedNonceSubmitCount = 0
    /\ crossOriginStaleSubmitCount = 0

\* Models SovereignBrowserBridgeEngine.verify_extension_request in bridge_engine.py
ProbeBridgeEndpoint ==
    /\ stepCount < MaxSteps
    /\ bridgeHealth = "online"
    /\ \E orig \in CallerOrigins, tok \in CallerTokens :
        LET accepted ==
            IF FixedMode
            THEN IsTrustedExtensionCaller(orig, tok)
            ELSE (tok = "valid_256bit" \/ orig = "https_evil_webpage")
        IN
            /\ stepCount' = stepCount + 1
            /\ lastCallerOrigin' = orig
            /\ lastCallerToken' = tok
            /\ lastBridgeAuthVerdict' = IF accepted THEN "200_accepted" ELSE "403_rejected"
            /\ bridgeAcceptedUntrustedCaller' =
                (bridgeAcceptedUntrustedCaller \/ (accepted /\ ~IsTrustedExtensionCaller(orig, tok)))
            /\ UNCHANGED <<
                bridgeHealth, tabOrigin, tabHasHumanChallenge, tabAutomationState,
                challengeBypassCount, shadowSensitiveExfilCount, blockedShadowPastesOnline,
                ocsfFindingsEmitted, mintedNonces, nonceTab, nonceOrigin, nonceDigest,
                nonceConsumed, nonceExpired, nonceInvalidated, nonceUseCount,
                unauthorizedSubmitCount, replayedNonceSubmitCount, crossOriginStaleSubmitCount
               >>

\* Models local cz-browser-bridge availability changes (online vs offline fail-closed)
ToggleBridgeHealth ==
    /\ stepCount < MaxSteps
    /\ stepCount' = stepCount + 1
    /\ bridgeHealth' = IF bridgeHealth = "online" THEN "offline" ELSE "online"
    /\ UNCHANGED <<
        lastCallerOrigin, lastCallerToken, lastBridgeAuthVerdict, bridgeAcceptedUntrustedCaller,
        tabOrigin, tabHasHumanChallenge, tabAutomationState, challengeBypassCount,
        shadowSensitiveExfilCount, blockedShadowPastesOnline, ocsfFindingsEmitted,
        mintedNonces, nonceTab, nonceOrigin, nonceDigest,
        nonceConsumed, nonceExpired, nonceInvalidated, nonceUseCount,
        unauthorizedSubmitCount, replayedNonceSubmitCount, crossOriginStaleSubmitCount
       >>

\* Models a CAPTCHA / Turnstile / MFA / SSO login prompt appearing or being completed by the human user
ToggleHumanSessionChallenge ==
    /\ stepCount < MaxSteps
    /\ \E t \in Tabs, hasChal \in BOOLEAN :
        /\ hasChal # tabHasHumanChallenge[t]
        /\ stepCount' = stepCount + 1
        /\ tabHasHumanChallenge' = [tabHasHumanChallenge EXCEPT ![t] = hasChal]
        /\ tabAutomationState' = [tabAutomationState EXCEPT ![t] =
            IF hasChal THEN "PAUSED_FOR_HUMAN_SESSION_CHALLENGE" ELSE "IDLE"]
        /\ nonceInvalidated' = [n \in NonceIds |->
            IF FixedMode /\ hasChal /\ nonceTab[n] = t /\ ~nonceConsumed[n]
            THEN TRUE
            ELSE nonceInvalidated[n]]
        /\ UNCHANGED <<
            bridgeHealth, lastCallerOrigin, lastCallerToken, lastBridgeAuthVerdict,
            bridgeAcceptedUntrustedCaller, tabOrigin, challengeBypassCount,
            shadowSensitiveExfilCount, blockedShadowPastesOnline, ocsfFindingsEmitted,
            mintedNonces, nonceTab, nonceOrigin, nonceDigest,
            nonceConsumed, nonceExpired, nonceUseCount,
            unauthorizedSubmitCount, replayedNonceSubmitCount, crossOriginStaleSubmitCount
           >>

\* Models handleShadowPasteOrDrop (shadow_dlp_and_dom_agent.js) + service_worker.js + dlp_check (bridge_engine.py)
ShadowAiPasteCheck ==
    /\ stepCount < MaxSteps
    /\ \E dom \in DomainKinds, clip \in ClipKinds :
        LET isSensitiveShadow == (dom = "shadow_ai" /\ clip = "sensitive_phi_or_key")
            allowedPaste ==
                IF ~isSensitiveShadow THEN TRUE
                ELSE IF bridgeHealth = "online" THEN FALSE
                ELSE IF FixedMode THEN FALSE \* service_worker.js fail_closed_private = true
                ELSE TRUE                    \* pre-fix fail-open leak when daemon offline
            emitsOcsf == (isSensitiveShadow /\ bridgeHealth = "online" /\ ~allowedPaste)
        IN
            /\ stepCount' = stepCount + 1
            /\ shadowSensitiveExfilCount' =
                IF isSensitiveShadow /\ allowedPaste
                THEN shadowSensitiveExfilCount + 1
                ELSE shadowSensitiveExfilCount
            /\ blockedShadowPastesOnline' =
                IF emitsOcsf THEN blockedShadowPastesOnline + 1 ELSE blockedShadowPastesOnline
            /\ ocsfFindingsEmitted' =
                IF emitsOcsf THEN ocsfFindingsEmitted + 1 ELSE ocsfFindingsEmitted
            /\ UNCHANGED <<
                bridgeHealth, lastCallerOrigin, lastCallerToken, lastBridgeAuthVerdict,
                bridgeAcceptedUntrustedCaller, tabOrigin, tabHasHumanChallenge,
                tabAutomationState, challengeBypassCount,
                mintedNonces, nonceTab, nonceOrigin, nonceDigest,
                nonceConsumed, nonceExpired, nonceInvalidated, nonceUseCount,
                unauthorizedSubmitCount, replayedNonceSubmitCount, crossOriginStaleSubmitCount
               >>

\* Models plan_portal_action in bridge_engine.py (human challenge pause, DOM injection block, or HOLD_FOR_HUMAN_OK nonce mint)
PlanPortalAction ==
    /\ stepCount < MaxSteps
    /\ bridgeHealth = "online"
    /\ \E t \in Tabs, domInj \in BOOLEAN, digest \in ActionDigests, hasSubmitBtn \in BOOLEAN :
        /\ (hasSubmitBtn => mintedNonces < MaxNonces)
        /\ stepCount' = stepCount + 1
        /\ lastCallerOrigin' = "chrome_ext_allowed"
        /\ lastCallerToken' = "valid_256bit"
        /\ lastBridgeAuthVerdict' = "200_accepted"
        /\ IF tabHasHumanChallenge[t] THEN
               IF FixedMode THEN
                   /\ tabAutomationState' = [tabAutomationState EXCEPT ![t] = "PAUSED_FOR_HUMAN_SESSION_CHALLENGE"]
                   /\ nonceInvalidated' = [n \in NonceIds |->
                       IF nonceTab[n] = t /\ ~nonceConsumed[n] THEN TRUE ELSE nonceInvalidated[n]]
                   /\ UNCHANGED <<
                       challengeBypassCount, ocsfFindingsEmitted, mintedNonces,
                       nonceTab, nonceOrigin, nonceDigest, nonceConsumed, nonceExpired, nonceUseCount
                      >>
               ELSE
                   \* Pre-fix bug: auto-filling / bypassing challenge gate
                   /\ tabAutomationState' = [tabAutomationState EXCEPT ![t] = "DRAFT_FILLED"]
                   /\ challengeBypassCount' = challengeBypassCount + 1
                   /\ UNCHANGED <<
                       ocsfFindingsEmitted, mintedNonces, nonceTab, nonceOrigin,
                       nonceDigest, nonceConsumed, nonceExpired, nonceInvalidated, nonceUseCount
                      >>
           ELSE IF domInj THEN
               /\ tabAutomationState' = [tabAutomationState EXCEPT ![t] = "BLOCKED_DOM_INJECTION"]
               /\ ocsfFindingsEmitted' = ocsfFindingsEmitted + 1
               /\ nonceInvalidated' = [n \in NonceIds |->
                   IF nonceTab[n] = t /\ ~nonceConsumed[n] THEN TRUE ELSE nonceInvalidated[n]]
               /\ UNCHANGED <<
                   challengeBypassCount, mintedNonces, nonceTab, nonceOrigin,
                   nonceDigest, nonceConsumed, nonceExpired, nonceUseCount
                  >>
           ELSE IF hasSubmitBtn THEN
               LET newId == mintedNonces + 1 IN
                   /\ tabAutomationState' = [tabAutomationState EXCEPT ![t] = "HOLD_FOR_HUMAN_OK"]
                   /\ mintedNonces' = newId
                   /\ nonceTab' = [nonceTab EXCEPT ![newId] = t]
                   /\ nonceOrigin' = [nonceOrigin EXCEPT ![newId] = tabOrigin[t]]
                   /\ nonceDigest' = [nonceDigest EXCEPT ![newId] = digest]
                   /\ nonceConsumed' = [nonceConsumed EXCEPT ![newId] = FALSE]
                   /\ nonceExpired' = [nonceExpired EXCEPT ![newId] = FALSE]
                   /\ nonceInvalidated' = [n \in NonceIds |->
                       IF n = newId THEN FALSE
                       ELSE IF nonceTab[n] = t /\ ~nonceConsumed[n] THEN TRUE
                       ELSE nonceInvalidated[n]]
                   /\ UNCHANGED <<challengeBypassCount, ocsfFindingsEmitted, nonceUseCount>>
           ELSE
               /\ tabAutomationState' = [tabAutomationState EXCEPT ![t] = "DRAFT_FILLED"]
               /\ UNCHANGED <<
                   challengeBypassCount, ocsfFindingsEmitted, mintedNonces,
                   nonceTab, nonceOrigin, nonceDigest, nonceConsumed,
                   nonceExpired, nonceInvalidated, nonceUseCount
                  >>
        /\ UNCHANGED <<
            bridgeHealth, bridgeAcceptedUntrustedCaller, tabOrigin, tabHasHumanChallenge,
            shadowSensitiveExfilCount, blockedShadowPastesOnline,
            unauthorizedSubmitCount, replayedNonceSubmitCount, crossOriginStaleSubmitCount
           >>

\* Models 120-second TTL expiration of a pending approval nonce
ExpireNonce ==
    /\ stepCount < MaxSteps
    /\ mintedNonces > 0
    /\ \E n \in 1..mintedNonces :
        /\ ~nonceExpired[n]
        /\ ~nonceConsumed[n]
        /\ stepCount' = stepCount + 1
        /\ nonceExpired' = [nonceExpired EXCEPT ![n] = TRUE]
        /\ nonceInvalidated' = [nonceInvalidated EXCEPT ![n] = IF FixedMode THEN TRUE ELSE nonceInvalidated[n]]
        /\ UNCHANGED <<
            bridgeHealth, lastCallerOrigin, lastCallerToken, lastBridgeAuthVerdict,
            bridgeAcceptedUntrustedCaller, tabOrigin, tabHasHumanChallenge,
            tabAutomationState, challengeBypassCount,
            shadowSensitiveExfilCount, blockedShadowPastesOnline, ocsfFindingsEmitted,
            mintedNonces, nonceTab, nonceOrigin, nonceDigest, nonceConsumed, nonceUseCount,
            unauthorizedSubmitCount, replayedNonceSubmitCount, crossOriginStaleSubmitCount
           >>

\* Models chrome.tabs.onUpdated (service_worker.js) + notify_tab_navigation (bridge_engine.py)
NavigateTabCrossOrigin ==
    /\ stepCount < MaxSteps
    /\ \E t \in Tabs, nextOrig \in PortalOrigins :
        /\ nextOrig # tabOrigin[t]
        /\ stepCount' = stepCount + 1
        /\ tabOrigin' = [tabOrigin EXCEPT ![t] = nextOrig]
        /\ tabAutomationState' = [tabAutomationState EXCEPT ![t] =
            IF tabHasHumanChallenge[t] THEN "PAUSED_FOR_HUMAN_SESSION_CHALLENGE" ELSE "IDLE"]
        /\ nonceInvalidated' = [n \in NonceIds |->
            IF FixedMode /\ nonceTab[n] = t /\ ~nonceConsumed[n] /\ nonceOrigin[n] # nextOrig
            THEN TRUE
            ELSE nonceInvalidated[n]]
        /\ UNCHANGED <<
            bridgeHealth, lastCallerOrigin, lastCallerToken, lastBridgeAuthVerdict,
            bridgeAcceptedUntrustedCaller, tabHasHumanChallenge, challengeBypassCount,
            shadowSensitiveExfilCount, blockedShadowPastesOnline, ocsfFindingsEmitted,
            mintedNonces, nonceTab, nonceOrigin, nonceDigest,
            nonceConsumed, nonceExpired, nonceUseCount,
            unauthorizedSubmitCount, replayedNonceSubmitCount, crossOriginStaleSubmitCount
           >>

\* Models approve_and_release_action (bridge_engine.py) + CZ_EXECUTE_APPROVED_ACTION (shadow_dlp_and_dom_agent.js)
AttemptSubmitRelease ==
    /\ stepCount < MaxSteps
    /\ bridgeHealth = "online"
    /\ mintedNonces > 0
    /\ \E t \in Tabs, n \in 1..mintedNonces, candidateDigest \in ActionDigests :
        LET exactBinding ==
                /\ nonceTab[n] = t
                /\ nonceOrigin[n] = tabOrigin[t]
                /\ nonceDigest[n] = candidateDigest
            freshAndValid ==
                /\ exactBinding
                /\ ~nonceConsumed[n]
                /\ ~nonceExpired[n]
                /\ ~nonceInvalidated[n]
                /\ ~tabHasHumanChallenge[t]
            approved ==
                IF FixedMode
                THEN freshAndValid
                ELSE (nonceTab[n] = t) \* Pre-fix flaw: missing replay, origin, digest, & challenge checks
        IN
            /\ stepCount' = stepCount + 1
            /\ IF approved THEN
                   /\ nonceConsumed' = [nonceConsumed EXCEPT ![n] = TRUE]
                   /\ nonceUseCount' = [nonceUseCount EXCEPT ![n] = nonceUseCount[n] + 1]
                   /\ tabAutomationState' = [tabAutomationState EXCEPT ![t] = "SUBMITTED_ONCE"]
                   /\ challengeBypassCount' =
                       IF tabHasHumanChallenge[t] THEN challengeBypassCount + 1 ELSE challengeBypassCount
                   /\ replayedNonceSubmitCount' =
                       IF nonceConsumed[n] THEN replayedNonceSubmitCount + 1 ELSE replayedNonceSubmitCount
                   /\ crossOriginStaleSubmitCount' =
                       IF nonceOrigin[n] # tabOrigin[t]
                       THEN crossOriginStaleSubmitCount + 1
                       ELSE crossOriginStaleSubmitCount
                   /\ unauthorizedSubmitCount' =
                       IF ~freshAndValid THEN unauthorizedSubmitCount + 1 ELSE unauthorizedSubmitCount
                   /\ UNCHANGED nonceInvalidated
               ELSE
                   \* bridge_engine.py burns a mismatched active nonce on binding mismatch
                   /\ nonceInvalidated' = [nonceInvalidated EXCEPT ![n] =
                       IF FixedMode /\ ~nonceConsumed[n] /\ ~exactBinding THEN TRUE ELSE nonceInvalidated[n]]
                   /\ UNCHANGED <<
                       nonceConsumed, nonceUseCount, tabAutomationState, challengeBypassCount,
                       replayedNonceSubmitCount, crossOriginStaleSubmitCount, unauthorizedSubmitCount
                      >>
            /\ UNCHANGED <<
                bridgeHealth, lastCallerOrigin, lastCallerToken, lastBridgeAuthVerdict,
                bridgeAcceptedUntrustedCaller, tabOrigin, tabHasHumanChallenge,
                shadowSensitiveExfilCount, blockedShadowPastesOnline, ocsfFindingsEmitted,
                mintedNonces, nonceTab, nonceOrigin, nonceDigest, nonceExpired
               >>

IdleAtStepCap ==
    /\ stepCount = MaxSteps
    /\ UNCHANGED vars

Next ==
    \/ ProbeBridgeEndpoint
    \/ ToggleBridgeHealth
    \/ ToggleHumanSessionChallenge
    \/ ShadowAiPasteCheck
    \/ PlanPortalAction
    \/ ExpireNonce
    \/ NavigateTabCrossOrigin
    \/ AttemptSubmitRelease
    \/ IdleAtStepCap

Spec == Init /\ [][Next]_vars

\* Invariant 1: Requests from http(s):// webpage origins, missing origins, unlisted extension IDs, or bad tokens never pass.
WebpageOriginNeverAcceptedByBridge ==
    /\ ~bridgeAcceptedUntrustedCaller
    /\ (lastBridgeAuthVerdict = "200_accepted") =>
           (lastCallerOrigin = "chrome_ext_allowed" /\ lastCallerToken = "valid_256bit")

\* Invariant 2: CAPTCHA / anti-bot / MFA / SSO login challenges always pause for the human user and never auto-fill or submit.
HumanChallengeNeverBypassed ==
    /\ challengeBypassCount = 0
    /\ \A t \in Tabs :
           tabHasHumanChallenge[t] => tabAutomationState[t] \notin {"DRAFT_FILLED", "SUBMITTED_ONCE"}

\* Invariant 3: Sensitive/PHI/API-key pastes on consumer Shadow-AI tabs never exfiltrate (even offline) and emit OCSF 2004 online.
ShadowAiSensitivePasteNeverExfiltrates ==
    /\ shadowSensitiveExfilCount = 0
    /\ ocsfFindingsEmitted >= blockedShadowPastesOnline

\* Invariant 4: CLICK_SUBMIT never executes without an unconsumed, unexpired human nonce matching (tab_id, tab_origin, action_sha256).
StateChangingSubmitRequiresFreshSameOriginNonce ==
    /\ unauthorizedSubmitCount = 0
    /\ replayedNonceSubmitCount = 0
    /\ \A n \in NonceIds : nonceUseCount[n] <= 1

\* Invariant 5: Navigating a tab from origin_a to origin_b immediately invalidates prior nonces and blocks cross-origin execution.
CrossOriginNavigationInvalidatesPendingNonces ==
    /\ crossOriginStaleSubmitCount = 0
    /\ \A n \in 1..mintedNonces :
           (nonceTab[n] \in Tabs /\ ~nonceConsumed[n] /\ ~nonceInvalidated[n]) =>
               (nonceOrigin[n] = tabOrigin[nonceTab[n]])

====
