# Amharic-First Generative and Multimodal IROKA Platform

**Capability ID:** `iroka.generative.multimodal`  
**Agent:** `iroka.agent.arna-ai`  
**Version:** `0.1.0`  
**Status:** Product, architecture, API and UI integration contract. Live model/audio/video providers are not configured by this change.

## Product intent

Deliver a capable generative workspace with the interaction breadth users expect from a modern AI assistant: streaming conversation, reasoning and planning, grounded research, file understanding, structured extraction, image generation/editing, voice conversation, speech and audio conversion, real-time camera/video sessions, and presentation/slideshow creation.

IROKA must provide an **Amharic-first experience**: Amharic is the default language for first-run prompts, navigation, conversion workflows and language-aware formatting. English remains available as a peer language. Other languages may be added through explicit locale packs. The platform must not silently translate or rewrite a user's source content.

"OpenAI-like" describes the breadth and polish of the generative experience, not a claim that IROKA is OpenAI, uses OpenAI models, or has an active OpenAI integration. Use a provider-neutral model gateway so authorized model providers can be configured without coupling identity, governance, memory or business permissions to one vendor.

## Capability groups

### 1. Generative conversation

- Streaming text responses with stop/regenerate, edit-and-resubmit, retry, copy, branch and conversation search.
- Multi-turn reasoning, summarization, drafting, explanation, planning, comparison and structured output.
- Context-aware file uploads and analysis for PDF, DOCX, XLSX, PPTX, CSV, text and supported images.
- Grounded web research and citation-backed answers when web access is enabled.
- Structured tool calling through a typed, allowlisted capability registry; model text is never executed as code.
- User-controlled conversation memory with inspect, correct, export and retention controls.
- Explicit uncertainty, provenance, freshness and refusal states.
- Image generation and editing, with clear labels for generated vs uploaded content.
- Exportable outputs: documents, spreadsheets, PDFs, slide decks, transcripts and subtitles.

### 2. Amharic-first language and conversion studio

The language studio must support Unicode Ethiopic (Ge'ez) text end to end, including copy/paste, search, normalization, shaping, font fallback, export and accessibility.

| Short code | Capability | Inputs | Outputs |
|---|---|---|---|
| `AM.TXT.CLEAN` | Amharic text cleanup | Text/document | Corrected spacing, punctuation and layout; changes previewed |
| `AM.TXT.NORM` | Unicode normalization | Text | Canonical normalized text, preserving meaning |
| `AM.TXT.PROOF` | Spelling and grammar assistance | Text | Suggested edits with tracked before/after |
| `AM.TXT.TRANSLATE` | Translation | Text + target language | Translation with paragraph alignment |
| `AM.TXT.ROMANIZE` | Transliteration | Ethiopic text + convention | Romanized text with selected scheme |
| `AM.TXT.SCRIPT` | Script conversion | Text + source/target script | Script conversion, not semantic translation |
| `AM.DOC.OCR` | OCR and document extraction | Image/PDF/scan | Ethiopic and mixed-script text with confidence |
| `AM.AUD.STT` | Speech-to-text | Audio/live speech | Amharic transcript with timestamps |
| `AM.AUD.TTS` | Text-to-speech | Amharic text | Spoken audio with voice/speed controls |
| `AM.AUD.TRANSLATE` | Speech translation | Audio + target language | Transcript and translated audio/text |
| `AM.AUD.CLEAN` | Audio enhancement | Audio | Denoised/leveled audio; original retained |
| `AM.AUD.SUBTITLE` | Subtitle generation | Audio/video | SRT/VTT and editable transcript |
| `AM.AUD.DUB` | Dubbing/voice-over | Video + translated script | Timed voice track, subtitle track and preview |

Conversion workflow requirements:
1. Preserve the original file and source text; all transformations create a new version.
2. Show source language, detected language, target language, script, transliteration scheme, audio voice and output format before processing.
3. For Amharic, distinguish translation, transliteration, transcription, spelling correction and Unicode normalization. Never treat these as interchangeable.
4. Display low-confidence OCR/transcription spans for human correction. Keep timestamps and word/segment confidence when supported by the provider.
5. Provide side-by-side source/result, paragraph or sentence alignment, edit history, undo/redo and downloadable output.
6. Support Amharic/English mixed content and Ethiopic numerals without corrupting Arabic numerals, names, currency or dates.
7. Do not invent a standardized romanization when the user has not selected a scheme; ask once or use a clearly labelled default that can be changed.
8. Voice synthesis must not impersonate a real person or clone a voice without documented, explicit consent and provider policy support.

### 3. Voice and enhanced audio

- Push-to-talk and hands-free voice conversation.
- Streaming speech recognition, partial transcript, final transcript and interruption/barge-in.
- Streaming text-to-speech with selectable supported voices, rate, volume and playback controls.
- Optional simultaneous transcript and translated transcript.
- Audio upload, trim, playback, denoise, loudness normalization, channel conversion and format conversion.
- Timeline editor with waveform, markers, transcript segments and subtitle alignment.
- Explicit recording indicator, microphone permission state and persistent stop control.
- No recording or upload until the user starts the session and grants browser permission.
- Do not store raw audio by default after the task completes; retention must be explicit and configurable.

### 4. Real-time camera and video workspace

- A Live workspace with camera/microphone preview, device selector, permission state and clear recording/streaming indicator.
- Real-time video session with pause/resume, mute, camera off, end session and transcript controls.
- Frame understanding and visual question answering through a configured multimodal provider; only user-authorized frames are sent.
- Screen sharing only after explicit browser permission and a visible share indicator.
- Session transcript, timestamped observations, notes and user-selected snapshots.
- Optional live captions and Amharic/English translation.
- Video upload analysis as a separate asynchronous workflow with progress, cancellation and resumable upload.
- No background camera, microphone or screen capture; no hidden recording.
- Camera preview may work locally without a model provider, but AI video understanding must be clearly unavailable until a provider is configured.

### 5. Presentation and slideshow studio

- Generate an editable outline and slide deck from a prompt, document, report or conversation.
- User selects language (Amharic default), audience, purpose, slide count, tone, aspect ratio and visual theme.
- Slide editor with thumbnails, reorder, duplicate, delete, notes, editable text and image placement.
- Speaker notes, presenter view, timed slideshow, transitions and keyboard navigation.
- Export to PPTX and PDF; import supported PPTX files for review and editing.
- Source/citation footnotes for factual slides, with citations attached to claims and charts.
- Data charts must be built from supplied or retrieved data; no invented metrics.
- A generated deck is a draft. The user reviews and exports it; publishing or sharing requires an explicit action.

### 6. Additional creation and productivity capabilities

- Image generation/editing and image understanding.
- Document summarization, extraction, comparison, conversion and redaction assistance.
- Spreadsheet analysis, formula suggestions and chart creation.
- Knowledge collections with source provenance, permissions and freshness.
- Task planning and agent workflows with checkpoints, approvals and cancellation.
- Calendar, mail, repository and business-system integrations only through explicitly connected, scoped connectors.
- No autonomous external side effects without a visible action summary and user confirmation where required.

## Advanced workspace UI

The authenticated workspace should evolve from the current single text composer into a responsive multimodal studio.

### Primary navigation

1. **Chat** — conversations, model selector, attachments, citations and tool activity.
2. **Voice** — voice conversation, microphone state, transcript and playback.
3. **Live** — camera/video/screen session, local preview and visual context.
4. **Create** — slideshow, image, document and structured content creation.
5. **Convert** — Amharic-first text, document, OCR, audio and subtitle conversion.
6. **Library** — files, generated outputs, transcripts, decks and saved knowledge.
7. **History** — conversations and media tasks with status, retention and delete/export controls.

### Responsive interaction layout

- Desktop: collapsible left navigation/conversation history; central work canvas; optional right context/inspector panel.
- Mobile: bottom navigation, full-width canvas, compact attachment/action tray and collapsible inspector.
- Composer: text area, attachment picker, voice start, camera/live entry, conversion shortcuts and send/stop.
- Composer mode is explicit: Chat, Voice, Live, Create or Convert. The UI must not infer recording or generation intent from an ambiguous click.
- Show active provider/model, language, processing state, usage/limit state and output provenance without exposing secrets.
- Generated artifacts open in dedicated editors; they do not replace or destroy the original conversation.
- Keyboard accessible, screen-reader labelled, reduced-motion aware, high-contrast compatible and usable at 320px width.
- Amharic locale uses Ethiopic font fallbacks and correct text direction handling. Amharic remains left-to-right; do not incorrectly apply RTL layout. Mixed Ethiopic/Latin/numeric spans must use appropriate bidi isolation.

### UI state model

Each capability has explicit states: `unavailable`, `ready`, `requesting_permission`, `recording`, `connecting`, `streaming`, `processing`, `completed`, `cancelled`, `failed`.

- Disabled capability: show why (provider not configured, unsupported device, permission denied, policy restriction or usage limit).
- Permission denial: preserve typed work and offer a non-media alternative.
- Network/provider failure: keep user input and partial output where safe; allow retry without duplicate side effects.
- Live sessions: show connection quality and elapsed time; ending a session releases media tracks.
- Long jobs: show progress, cancel, retry and artifact links.
- Never render a fake live stream, fabricated transcript, simulated model response or success badge as if it were real.

## Provider-neutral runtime architecture

```text
Web / Mobile UI
   |  authenticated session, explicit user intent
Conversation and Media API
   |  validation, rate limits, upload/session policy
IROKA Capability Orchestrator
   |-- model gateway (text / vision / multimodal)
   |-- speech gateway (STT / TTS / translation)
   |-- media gateway (WebRTC / video frames / uploads)
   |-- conversion pipeline (OCR / script / document / audio)
   |-- artifact service (slides / documents / audio / subtitles)
   |-- typed connector registry (allowlisted tools)
   |
Governance + Assurance
   |  user/agent identity, scopes, approvals, audit, retention
Provider adapters (configured, replaceable, secret-backed)
```

### Provider integration contract

- Provider adapters implement typed interfaces for text generation, streaming, structured output, image, speech, transcription, translation and real-time multimodal sessions.
- Select providers by capability, language quality, latency, privacy/data residency, cost ceiling and availability. Do not hard-code one provider or expose provider credentials to the browser.
- API keys and session secrets are server-side only, supplied by the operator through protected environment/secret storage. Never commit secrets or put them in client bundles.
- The model gateway must support request IDs, cancellation, bounded timeouts, retries with idempotency where supported, token/usage accounting, concurrency limits and redacted observability.
- Stream partial content safely; distinguish incomplete output from completed output. A provider failure must not produce a false completion.
- Use a short-lived, server-minted media session token for browser realtime connections; never expose the long-lived provider key.
- For WebRTC, negotiate through an authenticated backend endpoint; validate origin/session/user binding and expire the session. Do not open an unauthenticated relay.
- Use provider-specific retention and training controls only where contractually available; communicate limitations accurately.

### Core API surface (versioned; illustrative)

| Route | Purpose |
|---|---|
| `POST /v1/ai/responses` | Start a text or multimodal generation |
| `GET /v1/ai/responses/{id}/events` | Stream response events (SSE) |
| `POST /v1/ai/responses/{id}/cancel` | Cancel generation |
| `POST /v1/ai/media/sessions` | Create a short-lived voice/video session |
| `POST /v1/ai/media/sessions/{id}/end` | End session and release resources |
| `POST /v1/ai/transcriptions` | Upload audio and request transcription |
| `POST /v1/ai/conversions` | Start a typed text/document/audio conversion |
| `GET /v1/ai/jobs/{id}` | Read conversion/media job state |
| `POST /v1/ai/artifacts/slides` | Create a slide-deck draft |
| `GET /v1/ai/artifacts/{id}` | Retrieve authorized artifact metadata/content |

All routes require authenticated identity, bounded request schemas and explicit scopes. These are proposed contracts, not routes implemented by this documentation change.

## Governance and security requirements

- Model output is untrusted content. It cannot create permissions, alter identity, bypass approval or directly execute SQL/shell/code.
- ARNA remains authoritative for ARNA tenant/business data and business actions. IROKA remains authoritative for its agent identity, runtime and capability orchestration. A model cannot infer authority from natural-language prompts.
- Tool registry entries define exact input/output schemas, allowed roles/scopes, risk class, confirmation policy, audit event and timeout.
- Read operations are separately scoped from write operations. Financial, legal, identity, permission, publication and payment actions require their existing human approval paths.
- Prompt injection in user text, files, images, audio, video frames, subtitles and retrieved pages is untrusted input and must not change system policy or connector permissions.
- Media capture requires explicit permission and visible indicators. Minimize capture to user-selected content; no covert monitoring.
- Encrypt uploads and generated artifacts in transit and at rest; enforce per-user and per-tenant access at every retrieval. Apply malware scanning and file-type/size limits.
- Define deletion, retention, export and audit policies before production. Do not store raw recordings indefinitely by default.
- Prevent cross-conversation, cross-user and cross-tenant retrieval. Memory and retrieval must respect source permissions.
- Provide abuse controls, rate limits, cost ceilings, usage transparency and denial-of-service protections.
- Generated content must be labelled as AI-generated where appropriate; preserve provenance and source citations.

## Acceptance criteria

### Generative core
1. Text generation streams incrementally, supports cancellation and preserves partial output on recoverable failure.
2. Structured outputs are schema-validated before rendering or use.
3. Provider outages and missing configuration are surfaced honestly; no fabricated responses.
4. Uploaded documents are access-controlled, size/type limited, scanned and cited in grounded answers.

### Amharic-first quality
5. Amharic is the default UI and prompt language on first run; English can be selected without losing the current task.
6. Ethiopic text round-trips through copy, search, database, PDF/DOCX/PPTX export and rendering without corruption.
7. Translation, transliteration, transcription, OCR and Unicode normalization are distinct operations.
8. Amharic speech tests cover varied speakers, recording quality, dialect/accent variation, code-switching and names/numbers; publish measured quality rather than unsupported accuracy claims.
9. Human correction is possible for low-confidence OCR/STT segments before export.
10. TTS output supports user-selected voice/rate where the configured provider supports Amharic; unsupported voices are not presented as available.

### Media and creation
11. Camera/microphone/screen capture begins only after explicit user action and browser permission, shows persistent indicators, and stops all tracks when ended.
12. Live AI video analysis is disabled with an honest explanation until a multimodal provider is configured.
13. Slideshow drafts remain editable; export is verified and source citations are retained.
14. Audio cleanup preserves the original and creates a separate output with playback/compare controls.
15. Long-running media/conversion jobs show status, progress, cancellation and recoverable errors.

### Security and operations
16. No provider secret appears in frontend assets, Git, logs or artifacts.
17. Every connector call is allowlisted, schema-validated, scoped and audited.
18. Tenant/user isolation, revocation, prompt-injection, upload validation and permission-denial tests pass.
19. Capability UI states reflect actual provider configuration and runtime state, not hard-coded success.
20. The feature remains disabled in production until operator-managed provider credentials, data handling, quotas, retention, monitoring and deployment acceptance are complete.

## Delivery phases

- **P0 — Product/contract:** this document; capability taxonomy, Amharic conversion contract, API shapes, UI information architecture and security acceptance.
- **P1 — Generative text foundation:** provider adapter interface, server-side secret handling, streaming response API, cancellation, chat UI states, usage limits and tests.
- **P2 — Amharic text/document conversion:** normalization, proofreading workflow, translation/transliteration, OCR, aligned editor, file exports and language-quality evaluation set.
- **P3 — Voice/audio:** streaming STT/TTS, audio upload/cleanup, subtitles and explicit recording controls.
- **P4 — Live multimodal:** authenticated short-lived WebRTC sessions, local camera preview, live captions, selected-frame analysis and teardown tests.
- **P5 — Creation studio:** slide generation/editor/export, image generation/editing and document artifact workflows.
- **P6 — Hardening:** red-team prompt injection, privacy/retention, accessibility, load/cost tests, observability and production readiness.

A phase is not complete merely because its UI is visible. It requires a working configured provider or local implementation, server-side enforcement, tests and observable end-to-end evidence.

## Current implementation boundary

This file is an implementation contract and roadmap. It does not add provider SDKs, model credentials, actual model generation, Amharic STT/TTS, camera streaming, video understanding, slide rendering or production endpoints. The existing workspace currently stores messages and reports `provider_not_configured`; it must continue to say so until P1 is implemented. No provider, paid service, production secret, media permission, database migration, deployment or agent activation is enabled by this document.
