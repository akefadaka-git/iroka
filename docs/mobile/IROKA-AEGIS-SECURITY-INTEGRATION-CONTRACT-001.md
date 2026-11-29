# IROKA–AEGIS Integrated Security Backbone Contract

**Contract ID:** IROKA-AEGIS-SEC-001  
**Version:** 1.0.0  
**Status:** ARCHITECTURE FROZEN — IMPLEMENTATION LEDGER FROZEN — A3 SOURCE WORK NOT AUTHORIZED BY THIS DOCUMENT  
**Date:** 2026-11-29  
**IROKA repository / branch:** `akefadaka-git/iroka` / `feat/a3-android-integration-unification`  
**AEGIS repository:** `akefadaka-git/aegis_one`  
**Companion:** `docs/architecture/AEGIS-IROKA-INTEGRATED-SECURITY-ARCHITECTURE-001.md`

## 1. Purpose and product boundary

IROKA is the shared, governed security-intelligence and authorization backbone. It is not the end-user security product or device firewall. AEGIS ONE is the end-user device-security product and the local enforcement boundary on supported devices.

This contract defines the division of responsibility for:
- IROKA service and control-plane security;
- AEGIS protection on Android phones and Windows PCs;
- network firewalling, VPN, threat intelligence, device posture and security-event correlation;
- signed, narrowly scoped communication between IROKA and AEGIS.

There is one AEGIS ONE product and one integrated VPN/network-protection subsystem. No separate VPN repository or product is created by this architecture.

## 2. Frozen trust and authority model

### 2.1 IROKA responsibilities

IROKA MAY:
- authenticate and govern backend principals through G01/G02 and evaluate server-side capabilities through G09;
- correlate minimized, authorized security events and evidence;
- evaluate threat intelligence and policy context;
- return signed, versioned, scoped recommendations or authorization artifacts when a later approved transport and issuer design exists;
- maintain service-side audit evidence through G11;
- report its own service health and capability state.

IROKA MUST NOT:
- act as a remote root, kernel, antivirus engine or firewall on a user's device;
- execute arbitrary shell, script, code, reflection, dynamic loading or unrestricted device commands;
- treat a model response, task record, transport authentication, notification or ordinary `ALLOW` decision as an execution credential;
- override AEGIS local policy, user consent, device permissions, enrollment state or platform restrictions;
- receive endpoint private WireGuard keys, vault keys, recovery secrets, passwords, packet payloads or browsing/DNS histories by default.

### 2.2 AEGIS responsibilities

AEGIS MUST:
- maintain a local, deterministic, deny-by-default policy decision point;
- independently validate issuer, signature, schema, device/account/tenant binding, expiry, replay state, policy version, approval, local consent and platform capability before any protected operation;
- execute only through typed, allowlisted native adapters;
- keep device private keys and secrets on the endpoint in platform-protected storage where available;
- publish evidence-backed capability states, including UNKNOWN, UNSUPPORTED, DEGRADED and REQUIRES_PERMISSION;
- retain minimized local audit receipts and reconcile permitted receipts with IROKA when connected.

A valid IROKA signature is necessary for an IROKA-issued artifact but is never sufficient by itself to execute an action.

### 2.3 Final authority order

1. OS/hardware permission and platform security boundary.
2. AEGIS local hard policy, current capability evidence and user consent.
3. Valid, scoped, current human approval where the action class requires it.
4. Verified IROKA-issued artifact, if the operation requires one.
5. Typed AEGIS adapter and local audit gate.

Any missing, stale, revoked, ambiguous or unverifiable dependency fails closed. IROKA cannot promote a local DENY to ALLOW.

## 3. System architecture

```text
             IROKA — governed security backbone
  G01 identity | G02 authority | G09 capabilities | G11 audit
       threat analysis | policy context | signed artifacts
                         |
            authenticated, versioned contract
                         |
          +--------------+----------------+
          |                               |
     AEGIS Android                  AEGIS Windows
     local policy                   local policy
     capability evidence            capability evidence
     audit / replay ledger          audit / replay ledger
          |                               |
   Android VpnService             Windows Firewall / WFP
   local network filter            native network adapter
   WireGuard adapter               WireGuard adapter
   Android public APIs              least-privilege service
```

IROKA service infrastructure has its own deployment security boundary: ingress authentication, TLS/proxy trust, network segmentation, host firewall, egress restrictions, secret custody, patching, monitoring, backup and G11 audit. Those controls are operated at the IROKA hosting layer; they are not device firewall commands.

## 4. IROKA integration interface

### 4.1 Existing task lifecycle is not a command executor

The current `IROKA first-party task lifecycle API — A3 contract` is metadata-only. It accepts opaque input references, not prompts, documents, credentials or result payloads. It has PostgreSQL lifecycle and worker-lease primitives, but the documented state explicitly says no live HTTP task route, authenticated worker host, model invocation or protected-effect dispatcher is enabled.

Therefore:
- AEGIS integration MUST NOT assume a working IROKA HTTP endpoint or worker.
- A task submission is not a device command.
- A task lease or task-effect audit permit is not a device execution grant.
- The task lifecycle may be reused only after a separately verified adapter, service identity, transport and security contract exist.
- No protected action is enabled by this architecture.

### 4.2 Cross-repository artifact contract

The AEGIS companion contract defines the device-facing command/recommendation envelope. The following semantics are frozen:
- versioned strict schema; bounded size/depth; unknown fields/actions rejected;
- unique command/artifact ID, single-use nonce and idempotency key;
- issuer and key identifiers; exact audience; account, tenant and device-installation binding;
- subject, allowlisted action, typed parameters and resource scope;
- capability ID/version, policy version, risk class and approval reference;
- issued/not-before/expiry timestamps and signature over canonical bytes;
- device-side receipt binding the decision, execution status, policy version, clock quality and audit sequence.

The concrete wire format, signature algorithm, canonical encoding, issuer hierarchy/root ceremony, key rotation and revocation transport remain explicit engineering gates. Do not select these by guesswork or embed production trust roots in code.

### 4.3 Transport and delivery

No transport is selected or live. HTTPS is the expected trusted transport boundary for a future service, with TLS termination/proxy trust explicitly configured. Push notifications may wake the app but are never authority. The client must retrieve and verify the artifact through the authenticated channel. Offline execution is limited to a future, explicitly pre-authorized, short-lived allowlist; commands requiring current revocation or online policy fail closed offline.

## 5. Network and firewall responsibilities

- Android firewall enforcement is an AEGIS endpoint function. A normal Android app cannot install a kernel firewall. A local firewall may use Android `VpnService` and a TUN-based packet path, requiring user consent and competing with other VPN applications. It must be described as a local-VPN-based filter, not a privileged kernel firewall.
- Android VPN uses a maintained WireGuard implementation. AEGIS must disclose the active VPN, route/DNS behavior, permission state and recovery behavior. Always-on/lockdown is only claimed when the OS supports it and the user explicitly enables it.
- Windows firewall enforcement is an AEGIS endpoint function using supported Windows Firewall and/or Windows Filtering Platform interfaces. Any privileged service must be least-privilege, locally authenticated, signed, auditable and safely uninstallable. Driver/callout requirements, if any, require a separate feasibility and signing assessment.
- IROKA may distribute signed threat indicators or policy recommendations only after a trusted feed/update contract exists. It does not inspect packets or enforce firewall rules remotely.
- WireGuard is the initial VPN protocol. Use a maintained implementation; no custom VPN protocol or cryptography.
- Personal, Family and Enterprise identities, keys, gateway eligibility, routes, DNS policy, audit visibility and retention remain separated.
- No packet payload, browsing history, destination history or DNS query history is collected by default.

## 6. Security capabilities and limits

The integrated roadmap may include:
- local firewall and network policy;
- Personal VPN and Enterprise VPN;
- malicious-domain/phishing indicators and signed threat-feed updates;
- app/package and file-risk review within OS permissions;
- device posture and supported integrity signals;
- alerting, audit and incident correlation;
- user-controlled alarm and supported lost-device functions.

No capability may be marketed as active until its platform adapter supplies current evidence and acceptance tests. Android sandboxing prevents a normal app from performing unrestricted scans of other apps' private data or observing all processes. Windows controls depend on supported APIs, privileges and installation. TLS payload inspection, universal malware detection, stealth monitoring, remote wipe and privileged anti-theft are not implied.

## 7. Risk classes and protected actions

- P0/P1: low-impact local observations and notifications, subject to local policy.
- P2: reversible local configuration changes; require clear scope and consent.
- P3: consequential actions require explicit human approval, current signed scope and local revalidation.
- P4: destructive or irreversible actions (including wipe, key destruction and recovery disabling) remain disabled by default and require their own approved threat, authorization, rollback and acceptance contracts.

No remote action can add an issuer key that authorizes that same action, disable its own audit gate, expand its own capability, or bypass local user/platform controls.

## 8. Implementation ledger

All work below is planned, not evidence of implementation. Work is sequential unless dependencies and file ownership are proven conflict-free.

| ID | Repository | Work | Required exit evidence |
|---|---|---|---|
| IROKA-00 | Both | Read-only baseline reconciliation and exact SHA inventory | branch tips, tree/module inventory, open changes, test/build/dependency state |
| IROKA-01 | Both | Finalize shared wire schema, versioning, error semantics and compatibility tests | canonical test vectors, malformed/unknown-field rejection, version negotiation |
| IROKA-02 | IROKA | Issuer/key lifecycle and signed artifact service design | algorithm/encoding ADR, root ceremony, rotation/revocation and compromise drill; test-only keys first |
| IROKA-03 | IROKA | Authenticated service/transport adapter and worker-host boundary | G01 principal derivation, G02/G09 checks, rate limits, TLS/proxy trust, idempotency, no caller authority fields |
| IROKA-04 | IROKA | Security hardening of IROKA runtime | host firewall/network segmentation, ingress/egress policy, secrets, patching, monitoring, backup/restore and G11 evidence |
| IROKA-05 | AEGIS | Device-side artifact parser, verifier interfaces, replay ledger and receipt contract | test-key vectors, wrong-device/tenant/signer, expiry, replay, clock rollback and no-side-effect tests |
| IROKA-06 | AEGIS | Local policy/capability/audit integration | IROKA ALLOW cannot override local DENY; stale or unavailable policy fails closed |
| IROKA-07 | AEGIS Android | Local network filter and VPN adapter | VpnService consent/lifecycle, route/DNS/IPv4/IPv6/leak/reconnect tests and visible capability states |
| IROKA-08 | AEGIS Windows | Firewall/WFP adapter and least-privilege service | supported API feasibility, privilege boundary, rule lifecycle, tamper/recovery/uninstall tests |
| IROKA-09 | Both | Threat intelligence and signed update pipeline | provenance, signature, rollback, expiry, feed freshness, offline behavior and false-positive handling |
| IROKA-10 | Both | End-to-end integration and cross-platform conformance | forged/stale/replayed command denial; tenant/mode isolation; audit receipt reconciliation |
| IROKA-11 | Both | Exact-SHA A4 security and release evidence | SBOM, licenses, vulnerabilities, threat model, negative tests, device/PC evidence and no unresolved critical/high findings |

### 8.1 Work ordering and gates

1. IROKA-00 and AEGIS-00 must complete before implementation. AEGIS-00 includes the current Android branch and the cross-platform planning branch.
2. IROKA-01 and IROKA-02 must be frozen before any signed artifact is consumed.
3. IROKA-03 must be verified before a live IROKA endpoint is connected.
4. IROKA-05 and IROKA-06 must pass before any remote recommendation can influence a protected local operation.
5. Select and audit the maintained WireGuard engine before platform VPN adapter work.
6. Android and Windows adapters are separate native workstreams; platform parity is not assumed.
7. Threat feeds are not trusted until signature, provenance, rollback, freshness and offline semantics pass.
8. A4 is exact-SHA verification and security assessment; A5 deployment remains a separate decision.

### 8.2 Branch and change controls

- IROKA documentation baseline: `feat/a3-android-integration-unification`.
- AEGIS documentation/planning baseline: `docs/a2-cross-platform-product-revision`.
- AEGIS current Android implementation/test baseline: `docs/a1-baseline-a2-reconciliation`.
- Do not create branches, merge, retarget main, deploy, provision gateways, purchase services, generate production keys or enroll devices without separate authorization.
- This freeze changes documentation only. It does not modify application source, runtime configuration, production infrastructure or user-device state.

## 9. Known blockers and open engineering decisions

1. IROKA has no live task HTTP route, worker host or protected-effect dispatcher.
2. Cross-repository signing algorithm, canonical encoding, issuer hierarchy and root ceremony are open.
3. Trusted transport, device enrollment/identity binding and receipt endpoint are not implemented.
4. Android local firewall/VPN and Windows firewall/WFP enforcement adapters are not implemented by this integration.
5. WireGuard dependency selection and per-platform provenance/SBOM evidence remain gated.
6. Threat-intelligence source, licensing, signature format, freshness and update operations are unselected.
7. IROKA production hosting/runtime topology is not established by this repository review; service-side firewall readiness is therefore NOT VERIFIED.
8. AEGIS exact-SHA API 35 instrumentation run 46260841098 failed during emulator startup/shutdown with ADB broken-pipe exit 224; no test report artifact was uploaded. This is CI harness evidence, not a demonstrated application defect.

## 10. Frozen status

- Architecture: FROZEN at the responsibility and trust-boundary level described here.
- Detailed cryptographic/transport/platform ADRs: OPEN and gated.
- Implementation ledger: FROZEN as the ordered work plan above.
- A3 source implementation: NOT AUTHORIZED by this document.
- Live IROKA↔AEGIS endpoint: NOT CONNECTED.
- Firewall/VPN protection: NOT IMPLEMENTED by this integration.
- Production readiness: NOT ESTABLISHED.
- A4/A5: NOT STARTED / NOT AUTHORIZED.

**Next step:** execute the read-only A3.00 baseline inventory on the existing implementation branches and report exact SHAs and test/dependency evidence before any source edits.
