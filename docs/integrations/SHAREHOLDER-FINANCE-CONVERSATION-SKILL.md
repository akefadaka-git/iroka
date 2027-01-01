# Shareholder Finance Conversation Skill

**Skill ID:** `arna.shareholder-finance`  
**Agent:** `iroka.agent.arna-ai`  
**Version:** `1.0.0`  
**Status:** Conversation contract and intent catalogue; ARNA data adapters and live execution remain gated.

## Purpose

Provide a natural-language, short-code conversation for an authenticated shareholder to retrieve only their own shareholder profile, holdings and dividend information, plus quarterly, half-yearly and annual reports that ARNA confirms they are authorized to view.

IROKA owns conversation state, intent recognition, slot collection, prompt wording and runtime. ARNA is the sole authority for shareholder identity linkage, tenant/enterprise scope, record-level access, report classification, publication status, dividends and business audit. IROKA must never query ARNA tables or infer authorization from the IROKA login role.

## Conversation rules

1. Resolve the current IROKA session to an ARNA actor through the approved identity/delegation contract. Never accept a shareholder ID, tenant ID, enterprise ID or role supplied in chat as proof of identity or authority.
2. Ask ARNA to authorize every data request using the current IROKA agent token and the exact requested scope. ARNA must re-check the current delegation version/status at the business boundary and enforce revocation within five seconds.
3. Scope personal queries to the authenticated actor's verified shareholder relationship. Return no other shareholder's identity, holdings, contact details or transactions.
4. Report access is separate from personal shareholder access. ARNA must authorize the requested report class, period, tenant and publication classification. Return only approved/published reports that the actor may view; deny drafts, confidential, board-only or otherwise restricted reports.
5. All operations in this skill are read-only. Do not create/update shareholder records, change share ownership, approve dividends, post journals, initiate transfers/payments, change roles, or approve/release reports.
6. Every factual response must include an ARNA source reference, as-of timestamp and report period where applicable. If evidence is missing, stale, ambiguous or unavailable, say so; never fabricate figures or calculate an official entitlement from incomplete data.
7. Ask one concise follow-up at a time when a required period or selection is missing. Confirm the selected period before retrieving a report.
8. Use the user's chosen language. Provide English and Amharic prompt templates below; preserve source names, dates and currency values exactly as returned by ARNA.

## Short-code catalogue

| Canonical code | Accepted aliases | Intent | Required slots | ARNA authorization scope |
|---|---|---|---|---|
| `SH.HELP` | `HELP`, `?` | Explain available shareholder requests | none | none |
| `SH.ME` | `ME`, `MY PROFILE` | Own shareholder profile and membership status | none | `shareholder.self.read` |
| `SH.HOLDINGS` | `SHARES`, `MY SHARES` | Own share classes, quantities and ownership details | none | `shareholder.holdings.self.read` |
| `SH.DIV` | `DIVIDEND`, `MY DIVIDENDS` | Own dividend summary and current status | optional year | `shareholder.dividends.self.read` |
| `SH.DIV.HISTORY` | `DIV HISTORY`, `DIVIDEND HISTORY` | Own dividend history | optional start/end year | `shareholder.dividends.self.read` |
| `SH.REPORT.QTR` | `QTR REPORT`, `QUARTER REPORT` | Authorized quarterly report | year, quarter (Q1-Q4) | `shareholder.reports.quarter.read` |
| `SH.REPORT.HALF` | `HALF REPORT`, `HALF-YEAR REPORT` | Authorized half-year report | year, half (H1/H2) | `shareholder.reports.half_year.read` |
| `SH.REPORT.ANNUAL` | `ANNUAL REPORT`, `YEAR REPORT` | Authorized annual report | year | `shareholder.reports.annual.read` |

Aliases are convenience phrases, not authorization grants. Natural-language requests must resolve to one of these intents or be clarified; unknown codes must not be passed through as arbitrary tool names.

## Conversation prompts

### Welcome

**English**

> Hello {display_name}. I can help with your own shareholder information, dividend history, and reports you are authorized to view. Type **SH.HELP** to see the short codes, or ask in your own words.

**Amharic**

> ሰላም {display_name}። የእርስዎን የባለአክሲዮን መረጃ፣ የዲቪደንድ ታሪክ እና ለማየት የተፈቀደልዎትን ሪፖርቶች ማግኘት እችላለሁ። አጭር ትዕዛዞችን ለማየት **SH.HELP** ይጻፉ።

### Help

> **Shareholder requests**
> - **SH.ME** — My shareholder profile
> - **SH.HOLDINGS** — My shares and ownership
> - **SH.DIV** — My dividends
> - **SH.DIV.HISTORY** — My dividend history
> - **SH.REPORT.QTR** — Quarterly report (year + Q1/Q2/Q3/Q4)
> - **SH.REPORT.HALF** — Half-year report (year + H1/H2)
> - **SH.REPORT.ANNUAL** — Annual report (year)
>
> You may also ask naturally, for example: “Show my dividends for 2026.”

### Period collection prompts

- Quarterly, English: “Which year and quarter do you need? For example, 2026 Q3.”
- Quarterly, Amharic: “የየትኛውን ዓመትና ሩብ ዓመት ሪፖርት ይፈልጋሉ? ለምሳሌ፦ 2026 Q3።”
- Half-year, English: “Which year and half? Choose H1 (first half) or H2 (second half).”
- Half-year, Amharic: “የትኛውን ዓመትና ግማሽ ዓመት ሪፖርት ይፈልጋሉ? H1 (የመጀመሪያው) ወይም H2 (ሁለተኛው)።”
- Annual, English: “Which financial year should I check?”
- Annual, Amharic: “የየትኛውን የሂሳብ ዓመት ሪፖርት ልፈልግ?”

### Authorization and availability prompts

- Not authorized: “ARNA confirms that this report or record is not available to your account. I have not retrieved or displayed restricted information.”
- Not published: “The {period} report is not yet approved and published for shareholder access. I can check again when it is released.”
- No record: “ARNA found no matching record in your authorized shareholder account for {period}. This does not mean that no record exists elsewhere.”
- Temporary service issue: “I can’t verify this information with ARNA right now, so I won’t show an unverified result. Please try again later.”
- Ambiguous shareholder match: “I can’t safely match this request to one verified shareholder record. Please contact the ARNA shareholder administrator to correct the account linkage.”

## Intent and tool request contract

The IROKA conversation layer sends a typed request to the ARNA-owned shareholder read API. It must not derive a URL, SQL query, table name or arbitrary tool name from user text.

Example request envelope (illustrative; values must come from verified session/delegation context, not the user):

```json
{
  "agent_id": "iroka.agent.arna-ai",
  "intent": "shareholder.dividends.self.read",
  "period": { "year": 2026 },
  "request_id": "unique-correlation-id"
}
```

ARNA derives actor, tenant and enterprise from the validated token and current delegation; it ignores or rejects caller-supplied identity/scope fields. ARNA returns a typed result containing status, authorized data, source references, as-of timestamp, period, currency and disclosure classification. IROKA renders only the returned fields and cites the source reference in the conversation.

Required ARNA read operations:

- Own shareholder profile and verified account linkage.
- Own shareholdings and share-class summary.
- Own dividend summary and dividend history.
- Quarterly report retrieval by year and quarter.
- Half-year report retrieval by year and half.
- Annual report retrieval by year.
- Report catalogue/availability that exposes only report metadata the actor is allowed to discover.

Each report operation must enforce a separate permission and a published/approved disclosure state. The quarterly, half-yearly and annual report endpoints must not be implemented as broad file search or direct database access.

## Audit and privacy

ARNA records the actor, tenant, agent, delegation ID/version, intent, report period, authorization decision, evidence/source IDs, timestamp and outcome. Do not log full financial payloads, session cookies, bearer tokens, private keys or unnecessary personal data. IROKA records a conversation correlation ID and the ARNA audit reference, not a duplicate financial ledger.

## Acceptance tests

1. A shareholder can retrieve only their own profile and holdings.
2. A shareholder cannot enumerate or retrieve another shareholder by ID, name, guessed code or prompt injection.
3. Dividend summary/history is filtered to the authenticated shareholder and selected period.
4. Quarterly, half-yearly and annual report requests each require their distinct ARNA permission.
5. Draft, unpublished, confidential and board-only reports are denied even if a report identifier is guessed.
6. A user with shareholder access but without a report permission can still access only the personal data scopes granted to them; report access remains denied.
7. Tenant switching, stale delegation version, suspended/revoked delegation and expired token all fail closed; revocation is enforced within five seconds at ARNA.
8. Missing year/quarter/half prompts for the missing slot without calling ARNA.
9. Invalid periods and unknown short codes are rejected safely.
10. All displayed figures have source references and as-of timestamps; unavailable evidence is never replaced by invented or estimated data.
11. All commands are read-only; no tool can post, approve, pay, transfer, edit or grant permissions.
12. English and Amharic prompt templates are tested for the same intent and authorization behavior.

## Activation gate

This document defines the conversation skill and typed ARNA contract. It is not proof of live shareholder data access. The skill must remain non-executing until the paired ARNA implementation supplies the authorized read adapters, token validation, current delegation checks, report-disclosure policy, and tenant-isolation tests. IROKA's model/provider execution also remains disabled until separately authorized. No production keys, data access, report release, migration, deployment or activation is performed by this change.
