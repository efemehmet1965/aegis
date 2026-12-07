# AI Provider Generalization — Implementation Report

**Date:** 2026-12-07
**Project:** Aegis — Phishing Detection API
**Scope:** `internal/ai`, `config`, response metadata, docs
**Status:** Implemented and locally verified; EVREN live test pending credentials

---

## Executive summary

Aegis was hard-wired to DeepSeek despite exposing an `AIProvider` interface. The AI layer is now a single OpenAI-compatible provider driven by configuration, with presets for DeepSeek, OpenAI, **EVREN**, Ollama, OpenRouter, and custom gateways, plus an optional primary/fallback chain.

The change removes vendor lock-in, makes EVREN a first-class option (in-country inference), closes several reliability and logging gaps, and adds tests for configuration, HTTP behavior, retry, redaction, and fallback. No real provider was called during testing.

**Delivery note:** work is committed locally and intended for email/local archive. No remote push was performed; a local pre-push hook blocks accidental pushes.

---

## Authorization and isolation

| Item | Value |
|---|---|
| Target | Local repository owned by the requester |
| Authorization | Requester owns the code and requested the change |
| Third parties | None targeted; public provider documentation only |
| Execution | Local Go 1.25.4 toolchain under `%LOCALAPPDATA%\Temp\aegis-go` |
| Network | Unit tests use `httptest` only; no external provider calls |
| Secrets | No API key was read, written, or logged during verification |

---

## Method

1. Static review of the provider/config/handler wiring.
2. Test-first implementation per component.
3. `gofmt`, `go vet`, `go build`, `go test ./... -count=1`.
4. Local startup smoke test of `GET /api/v1/health`.
5. Diff review for key handling, error redaction, URL validation, and retry/cancellation.

---

## Changes

| Area | Change | Evidence |
|---|---|---|
| Configuration | `AI_*` envs, preset resolution, legacy `DEEPSEEK_*` only for `deepseek` | `config/config.go:46`, `config/presets.go` |
| Provider | DeepSeek-specific client replaced by generic OpenAI-compatible provider | `internal/ai/openai.go` |
| EVREN | Preset base URL, default model, 4096-token budget, `thinking:false`, terms-gate docs | `config/presets.go`, `README.md` |
| URL safety | Parse/validate scheme, host, userinfo, query, fragment; loopback-only HTTP | `internal/ai/openai.go:309` |
| Errors | Provider body truncated/sanitized; `error.code` surfaced; no raw body in logs | `internal/ai/openai.go:341` |
| Resilience | 429/5xx retry with `Retry-After` (≤10 s) or bounded backoff; context-aware | `internal/ai/openai.go:236` |
| Fallback | Optional primary/fallback chain; no fallback on cancellation; reports answering provider | `internal/ai/chain.go:19` |
| API | Additive `provider` and `ai_provider` fields | `internal/model/model.go`; `internal/handler/check.go` |
| Docs | Provider matrix, EVREN instructions, config table, no unverified accuracy claims | `README.md`, `.env.example` |
| Security | API key auth, per-IP rate limit, body/header caps, CORS allowlist, SSRF guard with dial-time IP pinning, hardened headers | `internal/security/middleware.go`, `internal/fetcher/ssrf.go`, `main.go` |
| Delivery | Multi-stage Dockerfile and `.dockerignore`; no secret images | `Dockerfile`, `.dockerignore` |

---

## Findings addressed

| # | Severity | Finding | Resolution |
|---|---|---|---|
| 1 | High (goal blocker) | Provider hard-wired to DeepSeek | Config-only provider selection + presets |
| 2 | Medium | `base + "/chat/completions"` double-slash bug | URL parser and path normalization |
| 3 | Medium | Full provider response body embedded in errors/logs | 200-char sanitized body; `error.code` extracted |
| 4 | Medium | Empty key sent as `Bearer `; opaque 401 | Pre-request validation with clear error |
| 5 | Medium | No 429/5xx handling | Bounded retry; `Retry-After` support |
| 6 | Low | JSON mode unavailable; fenced JSON only | Optional `response_format`; tolerant parser + one repair attempt |
| 7 | Low | No provider attribution | `provider` / `ai_provider` in response |
| 8 | Info | Unverified accuracy/pricing claims in README | Removed; replaced with measured-accuracy requirement |

---

## Verification evidence

Commands and results (Go 1.25.4, Windows amd64):

```text
gofmt -l <changed files>      -> no output
go vet ./...                  -> no output
go test ./... -count=1        -> PASS (config, ai, handler, parser, pkg)
go build ./...                -> success
GET /api/v1/health            -> HTTP 200 {"status":"ok","version":"1.0.0","uptime":"2s"}
GET health without auth       -> HTTP 200
POST /api/v1/check no auth    -> HTTP 401
POST /api/v1/check wrong key  -> HTTP 401
POST /check loopback URL      -> 200, fetch_error "blocked destination 127.0.0.1", ai_provider "heuristic"
```

Test coverage added:

- Config: defaults, EVREN defaults, legacy precedence, no key inheritance, preset lookup, thinking validation, fallback resolution, insecure-base flag.
- Provider: URL building, success, fenced JSON, malformed JSON, 401 no-retry, 429 retry, long `Retry-After` no-retry, redaction, missing key, JSON mode, thinking flag, context cancellation, preset resolution.
- Chain: fallback used, both fail, context cancellation does not fall back, same-provider and no-fallback cases.
- Handler: heuristic fallback label/confidence/provider.

---

## Residual risks and required work before the submission email

1. **No CI pipeline**; the multi-stage Dockerfile is included, but build/test/`govulncheck` automation is not.
2. **No benchmark**; the classifier has no measured accuracy or false-positive rate.
3. **EVREN live test pending:** needs an `evren_llm_...` key and one-time terms acceptance.
4. **KVKK/data-flow note** must state which provider receives page-derived features and where it runs.
5. **Reverse proxy:** rate limiting keys on `RemoteAddr`; enforce limits at the proxy if it terminates client connections.

---

## EVREN readiness checklist

- [x] Base URL: `https://evren-llmapi.ssyz.org.tr/v1`
- [x] Auth: `Authorization: Bearer evren_llm_...` (gateway also accepts `X-API-Key`)
- [x] Default model: `deepseek-v4.1-flash`; alternatives documented
- [x] `max_tokens` 4096 (EVREN requires ≥2048 for reasoning models)
- [x] `thinking:false` for classification
- [ ] API key provided by owner
- [ ] Terms accepted once (`/v1/terms/status`, `/v1/terms/text`, `/v1/terms/accept`)
- [ ] Live `/api/v1/check` returns `"ai_provider":"evren"`

---

## References

- EVREN LLM Gateway panel documentation, accessed 2026-12-07: base URL, OpenAI-compatible `/chat/completions`, model IDs, terms gate, `Retry-After`, `error.code`.
- https://evren.ssyz.org.tr/
- https://www.donanimhaber.com/turkiye-nin-yapay-zeka-platformu-evren-erisime-acildi--210971 (28.09.2026)
- https://www.aa.com.tr/tr/bilim-teknoloji/savunma-sanayisinin-milli-yapay-zeka-platformu-evren-kullanima-acildi/4070613
- https://siberguvenlik.gov.tr/iletisim (07.12.2026)
