# Aegis — Phishing Detection API

A high-performance URL threat classification API built with Go. Fetches page content, extracts forensic features, performs multi-layer heuristic scoring, and uses an OpenAI-compatible LLM (DeepSeek, EVREN, OpenAI, Ollama, or a custom gateway) for threat labeling.

**Repository:** https://github.com/efemehmet1965/aegis

---

## Features

- **Multi-layer detection pipeline**: Heuristic pre-analysis + LLM-based classification
- **Multi-label classification**: 16 threat categories across 5 groups (phishing, malware, harmful content, parked domains, safe)
- **Domain forensic analysis**: Shannon entropy, consonant/vowel ratio, digit ratio, random pattern detection, typosquatting checks
- **WHOIS integration**: Domain age, registrar, free hosting detection
- **Reverse IP lookup**: Discover co-hosted domains on the same IP (sweep mode)
- **SSL/TLS analysis**: Certificate validity, self-signed detection, expiration tracking
- **Resilient fetching**: HTTPS with TLS validation, insecure fallback for suspicious certs, HTTP downgrade
- **Turkish phishing keyword detection**: Specialized detection for Turkish financial/government phishing campaigns
- **Few-shot AI prompting**: LLM prompt includes real phishing examples for improved accuracy
- **Pre-analysis override**: Heuristic engine can override AI decisions for high-confidence cases
- **Provider-agnostic AI**: Any OpenAI-compatible endpoint; presets for DeepSeek, OpenAI, EVREN, Ollama, OpenRouter, and custom gateways
- **Optional fallback**: Primary/fallback chain with the answering provider reported in the response

---

---

## AI Providers

Aegis speaks the OpenAI chat-completions contract. Any OpenAI-compatible endpoint works; switch with environment variables, no code changes.

| Provider | Preset | Base URL | Model default | Key |
|----------|--------|----------|---------------|-----|
| DeepSeek | `deepseek` | `https://api.deepseek.com/v1` | `deepseek-chat` | required |
| OpenAI | `openai` | `https://api.openai.com/v1` | set `AI_MODEL` | required |
| EVREN | `evren` | `https://evren-llmapi.ssyz.org.tr/v1` | `deepseek-v4.1-flash` | required |
| Ollama | `ollama` | `http://localhost:11434/v1` | set `AI_MODEL` | optional |
| OpenRouter | `openrouter` | `https://openrouter.ai/api/v1` | set `AI_MODEL` | required |
| Custom | `custom` | `AI_BASE_URL` | `AI_MODEL` | optional |

```bash
# DeepSeek (default)
AI_PROVIDER=deepseek
AI_API_KEY=sk-...
AI_MODEL=deepseek-chat

# EVREN
AI_PROVIDER=evren
AI_BASE_URL=https://evren-llmapi.ssyz.org.tr/v1
AI_API_KEY=evren_llm_...
AI_MODEL=deepseek-v4.1-flash
```

### EVREN — Türkiye's national AI platform

EVREN is the SSB national AI platform (`evren.ssyz.org.tr`, e-Devlet login). Its LLM gateway is OpenAI-compatible and runs on an in-country H200 cluster. For public-sector deployments this keeps inference and page-derived features in Türkiye.

- Base URL: `https://evren-llmapi.ssyz.org.tr/v1`
- Auth: `Authorization: Bearer evren_llm_...` (the gateway also accepts `X-API-Key`)
- Models: `deepseek-v4.1-flash` (default), `glm-5.3`, `qwen3.8-flash-next`, `gemma-4-31b`, or `auto`
- Budget: EVREN's reasoning models share `max_tokens` between thinking and the answer. The preset uses 4096; do not go below 2048. `AI_THINKING=off` (default) sends `thinking:false` for classification.
- One-time terms gate: the gateway returns `403 terms_not_accepted` until the account accepts the current terms:

```bash
curl "https://evren-llmapi.ssyz.org.tr/v1/terms/status" -H "Authorization: Bearer $EVREN_API_KEY"
curl "https://evren-llmapi.ssyz.org.tr/v1/terms/text"   -H "Authorization: Bearer $EVREN_API_KEY"
curl -X POST "https://evren-llmapi.ssyz.org.tr/v1/terms/accept" \
  -H "Authorization: Bearer $EVREN_API_KEY" -H "Content-Type: application/json" \
  -d '{"version": <current_version>}'
```

`response_format` is only sent when `AI_JSON_MODE=on` and the model card supports it. The default `auto` omits it.

### Switching providers

No code changes. Set `AI_PROVIDER`, `AI_BASE_URL`, `AI_API_KEY`, `AI_MODEL`. Legacy `DEEPSEEK_*` variables are still honored when the provider is `deepseek`.

The `AIProvider` interface in `internal/ai/provider.go` has two methods:

```go
type AIProvider interface {
    Analyze(ctx context.Context, url string, features *model.PageFeatures) (*model.AIAnalysis, error)
    Name() string
}
```

`internal/ai/openai.go` implements it for every OpenAI-compatible endpoint; `internal/ai/chain.go` adds the optional fallback. Native-only vendors (Gemini/Anthropic native protocols) need a separate adapter; the interface leaves room.

### Optional fallback

```bash
AI_FALLBACK_PROVIDER=deepseek
AI_FALLBACK_API_KEY=sk-...
AI_FALLBACK_MODEL=deepseek-chat
```

If the primary fails (quota, 5xx, timeout), Aegis tries the fallback once and reports the provider that answered in `ai_provider`. Off by default.

---

## Architecture

```
URL Input
  |
  +--> [1] WHOIS Lookup (domain age, registrar, free hosting)
  |
  +--> [2] HTTP Fetch (HTML + SSL certificate)
  |     TLS validated -> insecure fallback -> HTTP downgrade
  |
  +--> [3] Feature Extraction
  |     Page meta (title, description, favicon)
  |     Form analysis (password fields, external actions, hidden inputs)
  |     Link analysis (internal/external ratio, unique domains)
  |     Script/iframe enumeration
  |     Visible text extraction
  |     Domain entropy, CV ratio, digit ratio, suspicion score
  |
  +--> [4] Pre-Analysis Scoring (6-layer heuristic)
  |     Hard rules (domain patterns, free hosting + keywords)
  |     Domain structure, TLD, WHOIS, SSL, content layers
  |     Output: 0-100 score + recommendation
  |
  +--> [5] AI Analysis (DeepSeek LLM)
  |     Few-shot prompting with labeled examples
  |     Multi-label classification output
  |
  +--> [6] Decision Fusion
        Pre-analyzer override for high-confidence cases
        Final: is_threat, label, category, confidence, risk_level
```

## API Endpoints

### `POST /api/v1/check`

Analyze a single URL for threats.

**Request:**
```json
{
  "url": "https://suspicious-site.xyz/login"
}
```

**Response:**
```json
{
  "url": "https://suspicious-site.xyz/login",
  "is_threat": true,
  "label": "banking_phishing",
  "category": "phishing",
  "confidence": 0.92,
  "ai_provider": "evren",
  "analysis": {
    "is_threat": true,
    "label": "banking_phishing",
    "category": "phishing",
    "confidence": 0.92,
    "risk_level": "high",
    "provider": "evren",
    "reasons": ["Domain only 2 days old", "Self-signed SSL certificate", "Free hosting subdomain"],
    "indicators": ["brand_new_domain", "self_signed_ssl", "free_hosting"],
    "domain_flags": {
      "suspicious_tld": true,
      "typosquatting": false,
      "recently_registered": true,
      "imitates_brand": "",
      "uses_free_hosting": true,
      "url_length_excessive": false
    }
  },
  "features": {
    "title": "Bank Login",
    "has_password_field": true,
    "domain_entropy": 3.12,
    "domain_suspicion_score": 55,
    "whois_info": {
      "domain_age_days": 2,
      "is_newly_registered": true,
      "is_free_hosting": true
    }
  },
  "pre_analysis": {
    "total_score": 80,
    "recommendation": "likely_phishing",
    "flags": ["hard_rule_free_hosting_plus_keyword_plus_number"]
  }
}
```

### `POST /api/v1/sweep`

Check a URL and scan all domains on the same IP.

**Request:**
```json
{
  "url": "https://known-phishing.xyz",
  "scan_siblings": true
}
```

### `GET /api/v1/health`

Health check endpoint.

## Threat Labels

| Category | Labels |
|----------|--------|
| `phishing` | `banking_phishing`, `social_media_phishing`, `government_phishing`, `ecommerce_scam`, `investment_scam`, `credential_harvesting`, `generic_phishing` |
| `malware` | `malware`, `cryptominer` |
| `harmful_content` | `gambling`, `adult_content`, `fake_news`, `spam` |
| `parked` | `parked_domain`, `defaced` |
| `safe` | `safe` |

## Risk Levels

| Level | Description |
|-------|-------------|
| `safe` | No threat detected |
| `low` | Minor suspicious indicators |
| `medium` | Several suspicious indicators, needs review |
| `high` | Strong phishing/threat indicators |
| `critical` | Confirmed threat, multiple critical indicators |

## Quick Start

### Prerequisites

- Go 1.25 or later
- An API key for the chosen provider: EVREN (`evren_llm_...`), DeepSeek, OpenAI, or OpenRouter. Ollama needs no key.

### Installation

```bash
# Unzip the delivered archive, then:
cd aegis
cp .env.example .env
# Edit .env: set AI_PROVIDER and AI_API_KEY
# (AI_MODEL only when the preset has no default)
# (legacy DEEPSEEK_* variables still work when AI_PROVIDER=deepseek)
```

### Run

```bash
go run main.go
```

Server starts on `http://localhost:8080`.

### Test

```bash
# Unit tests
go test ./...

# Check a URL
curl -X POST http://localhost:8080/api/v1/check \
  -H "Content-Type: application/json" \
  -d '{"url":"https://example.com"}'

# Sweep mode (reverse IP + bulk scan)
curl -X POST http://localhost:8080/api/v1/sweep \
  -H "Content-Type: application/json" \
  -d '{"url":"https://suspicious.xyz","scan_siblings":true}'
```

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `8080` | Server port |
| `LOG_LEVEL` | `info` | debug, info, warn, error |
| `API_KEY` | — | Bearer / `X-API-Key`; empty disables auth (development only) |
| `RATE_LIMIT_RPS` | `10` | Per-IP token refill rate |
| `RATE_LIMIT_BURST` | `20` | Per-IP burst |
| `CORS_ALLOWED_ORIGINS` | — | Comma-separated; empty disables CORS |
| `MAX_REQUEST_BYTES` | `1048576` | Request body cap |
| `SSRF_PROTECTION` | `true` | Block private/loopback/metadata and pin resolved IPs |
| `AI_PROVIDER` | `deepseek` | `deepseek`, `openai`, `evren`, `ollama`, `openrouter`, `custom` |
| `AI_BASE_URL` | preset | Must include the version prefix, e.g. `https://host/v1` |
| `AI_API_KEY` | — | Provider key; never logged |
| `AI_MODEL` | preset | Model ID; required for `openai`, `ollama`, `openrouter`, `custom` |
| `AI_TIMEOUT_SEC` | `60` | Whole-request timeout |
| `AI_MAX_TOKENS` | preset (`4096` for EVREN) | Output budget |
| `AI_JSON_MODE` | `auto` | `auto`, `on`, `off`; only send `response_format` when supported |
| `AI_THINKING` | `off` | `auto`, `on`, `off`; EVREN only |
| `AI_FALLBACK_PROVIDER` | — | Optional fallback preset |
| `AI_FALLBACK_BASE_URL` | preset | Fallback base URL |
| `AI_FALLBACK_API_KEY` | — | Fallback key |
| `AI_FALLBACK_MODEL` | preset | Fallback model |
| `AI_ALLOW_INSECURE_BASE_URL` | `false` | Allow non-loopback `http://` (local gateways only) |
| `DEEPSEEK_API_KEY` / `DEEPSEEK_MODEL` / `DEEPSEEK_BASE_URL` | — | Legacy; honored only when `AI_PROVIDER=deepseek` |
| `FETCH_TIMEOUT_SEC` | `15` | HTTP fetch timeout |
| `MAX_BODY_SIZE_MB` | `5` | Max page body size |
| `VIEWDNS_API_KEY` | — | ViewDNS API key (optional, for reverse IP) |
| `MAX_SIBLING_SCANS` | `20` | Max domains to scan in sweep mode |
| `SWEEP_CONCURRENCY` | `5` | Concurrent scans in sweep mode |

## Security

- **Authentication:** set `API_KEY`; requests must send `Authorization: Bearer <key>` or `X-API-Key`. Comparison is constant-time. `GET /api/v1/health` stays public.
- **Rate limiting:** per-client-IP token bucket (`RATE_LIMIT_RPS`, `RATE_LIMIT_BURST`). It uses `RemoteAddr`, not `X-Forwarded-For`, so clients cannot choose their bucket.
- **SSRF guard:** the fetcher resolves the host, rejects loopback, private, link-local, CGNAT, benchmarking, reserved, and multicast addresses, and pins the connection to the validated IP at dial time. Redirects are re-validated. Disable only with `SSRF_PROTECTION=false`.
- **Request limits:** 1 MiB body cap, 1 MiB header cap, 10 s read-header timeout.
- **Provider hygiene:** API keys are never logged; provider error bodies are truncated and sanitized; base URLs reject embedded credentials and non-HTTPS remote hosts.
- **CORS:** disabled unless `CORS_ALLOWED_ORIGINS` is set.

### Docker

```bash
docker build -t aegis .
docker run --rm -p 8080:8080 --env-file .env aegis
```

## Project Structure

```
aegis/
  main.go                       Entry point, HTTP server
  config/config.go              Environment-based configuration
  pkg/utils.go                  URL normalization, domain analysis utilities
  internal/
    model/model.go              All data types (request, response, analysis)
    fetcher/
      http.go                   HTTP page fetching with TLS fallback
      reverse_ip.go             Reverse IP lookup (HackerTarget, ViewDNS, DNS PTR)
      whois.go                  WHOIS domain lookup
    parser/parser.go            HTML parsing and feature extraction (goquery)
    analyzer/heuristic.go       Multi-layer pre-AI heuristic scoring
    ai/
      provider.go               AI provider interface
      openai.go                 OpenAI-compatible provider (all presets)
      chain.go                  Optional primary/fallback chain
    handler/
      check.go                  POST /api/v1/check
      sweep.go                  POST /api/v1/sweep
      health.go                 GET /api/v1/health
```

## Extending

### Adding a provider preset

Add an entry to `config/presets.go` with a base URL, an optional model default, and capability flags (`RequiresKey`, `JSONMode`, `SupportsThinking`, `MaxTokens`). No handler changes are needed.

### Supporting a native (non-OpenAI) API

Implement `AIProvider` in `internal/ai/` and return it from `ai.New` (or a named constructor) instead of `newFromConfig`. The prompt helpers in `openai.go` are provider-agnostic and can be reused.

### Adding a new threat label

Add the label to `model.ValidLabels` and update the AI system prompt in `internal/ai/openai.go`.

## Before production / before submission

This is a detection prototype, not a hardened public service. Before exposing it to untrusted networks or submitting it for operational use:

- Set `API_KEY` and run behind a TLS-terminating reverse proxy. Rate limiting sees the proxy IP, so enforce limits at the proxy as well.
- Add CI (build, tests, `govulncheck`); a multi-stage Dockerfile is included.
- Benchmark the classifier and publish measured accuracy. This README intentionally makes no accuracy claim until that exists.
- Document the KVKK/data flow: which provider receives page-derived features, where it runs, and how long it retains them.
- Complete the EVREN live check with the account key after accepting the terms.

## License

MIT — See [LICENSE](LICENSE) for details.

---

# Aegis — Oltalama Tespit API'si (TR)

Go ile yazilmis yuksek performansli URL tehdit siniflandirma API'si. Sayfa icerigini ceker, adli analiz ozellikleri cikarir, cok katmanli sezgisel skorlama yapar ve tehdit etiketlemesi icin OpenAI-uyumlu bir LLM (DeepSeek, EVREN, OpenAI, Ollama veya ozel gateway) kullanir.

## Ozellikler

- **Cok katmanli tespit**: Sezgisel on-analiz + LLM tabanli siniflandirma
- **Coklu etiket siniflandirmasi**: 5 grupta 16 tehdit kategorisi
- **Domain adli analizi**: Shannon entropisi, sessiz/sesli harf orani, rakam orani, rastgele desen tespiti, typosquatting kontrolleri
- **WHOIS entegrasyonu**: Domain yasi, registrar, ucretsiz hosting tespiti
- **Ters IP sorgulama**: Ayni IP'deki diger domain'leri bulma ve tarama
- **SSL/TLS analizi**: Sertifika gecerliligi, self-signed tespiti, son kullanim takibi
- **Dayanikli fetch**: TLS dogrulamali HTTPS, supheli sertifikalar icin insecure fallback, HTTP'ye dusme
- **Turkce oltalama anahtar kelime tespiti**: Turk finans/kurumsal oltalama kampanyalari icin ozel tespit
- **Few-shot AI prompting**: LLM prompt'u dogrulugu artirmak icin gercek oltalama ornekleri icerir
- **On-analiz override**: Yuksek guvenli durumlarda sezgisel motor AI kararini gecersiz kilabilir
- **Saglayicidan bagimsiz AI**: OpenAI-uyumlu her uç; DeepSeek, OpenAI, EVREN, Ollama, OpenRouter ve ozel gateway preset'leri
- **Opsiyonel yedek**: Birincil/yedek zinciri; yanitta hangi saglayicinin cevapladigi gorunur

---

## AI Saglayicilari (TR)

Aegis, OpenAI sohbet tamamlama sozlesmesini konusur. OpenAI-uyumlu her uç, kod degisikligi olmadan yapilandirmayla calisir.

| Saglayici | Preset | Base URL | Varsayilan model | Anahtar |
|---|---|---|---|---|
| DeepSeek | `deepseek` | `https://api.deepseek.com/v1` | `deepseek-chat` | gerekli |
| OpenAI | `openai` | `https://api.openai.com/v1` | `AI_MODEL` ile | gerekli |
| EVREN | `evren` | `https://evren-llmapi.ssyz.org.tr/v1` | `deepseek-v4.1-flash` | gerekli |
| Ollama | `ollama` | `http://localhost:11434/v1` | `AI_MODEL` ile | opsiyonel |
| OpenRouter | `openrouter` | `https://openrouter.ai/api/v1` | `AI_MODEL` ile | gerekli |
| Ozel | `custom` | `AI_BASE_URL` | `AI_MODEL` | opsiyonel |

### EVREN — Turkiye'nin milli yapay zeka platformu

EVREN, SSB'nin milli yapay zeka platformudur (`evren.ssyz.org.tr`, e-Devlet girisi). LLM gateway'i OpenAI-uyumludur ve yurt icindeki H200 kumesinde calisir. Kamu kurumlari icin cikarim ve sayfa turevi ozellikler Turkiye'de kalir.

- Base URL: `https://evren-llmapi.ssyz.org.tr/v1`
- Kimlik: `Authorization: Bearer evren_llm_...` (gateway `X-API-Key` de kabul eder)
- Modeller: `deepseek-v4.1-flash` (varsayilan), `glm-5.3`, `qwen3.8-flash-next`, `gemma-4-31b` veya `auto`
- Butce: akil yuruten modellerde `max_tokens` dusunme ve yanit icin ortaktir. Preset 4096 kullanir; 2048'in altina inmeyin. `AI_THINKING=off` (varsayilan) siniflandirmada `thinking:false` gonderir.
- Tek seferlik kullanim sartlari: ilk cagridan once kabul edilmelidir; aksi halde `403 terms_not_accepted` doner. Uc adim README'nin Ingilizce bolumundedir.
- `response_format` yalnizca `AI_JSON_MODE=on` ve model karti destekliyorsa gonderilir. Varsayilan `auto` gondermez.

### Saglayici degistirme

Kod degisikligi gerekmez: `AI_PROVIDER`, `AI_BASE_URL`, `AI_API_KEY`, `AI_MODEL` ayarlanir. `AI_PROVIDER=deepseek` iken eski `DEEPSEEK_*` degiskenleri hala gecerlidir.

### Opsiyonel yedek

```bash
AI_FALLBACK_PROVIDER=deepseek
AI_FALLBACK_API_KEY=sk-...
AI_FALLBACK_MODEL=deepseek-chat
```

Birincil saglayici hata verirse (kota, 5xx, timeout) Aegis yedegi bir kez dener ve yanitta `ai_provider` alaninda gercek saglayiciyi bildirir. Varsayilan olarak kapalidir.

---

## Hizli Baslangic

```bash
# Teslim edilen arsivi acin, sonra:
cd aegis
cp .env.example .env
# .env dosyasini duzenle: AI_PROVIDER ve AI_API_KEY
# (preset modeli yoksa AI_MODEL)
# (AI_PROVIDER=deepseek iken eski DEEPSEEK_* degiskenleri de calisir)
go run main.go
```

## Tehdit Etiketleri

| Kategori | Etiketler |
|----------|-----------|
| `phishing` | `banking_phishing`, `social_media_phishing`, `government_phishing`, `ecommerce_scam`, `investment_scam`, `credential_harvesting`, `generic_phishing` |
| `malware` | `malware`, `cryptominer` |
| `harmful_content` | `gambling`, `adult_content`, `fake_news`, `spam` |
| `parked` | `parked_domain`, `defaced` |
| `safe` | `safe` |

## Risk Seviyeleri

| Seviye | Aciklama |
|--------|----------|
| `safe` | Tehdit tespit edilmedi |
| `low` | Kucuk supheli gostergeler |
| `medium` | Birkac supheli gosterge, incelenmeli |
| `high` | Guclu oltalama/tehdit gostergeleri |
| `critical` | Kesinlesmis tehdit, kritik gostergeler |

## Lisans

MIT — Detaylar icin [LICENSE](LICENSE) dosyasina bakin.
