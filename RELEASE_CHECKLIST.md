# Sentinel Release Checklist

## Instructions
For each item, mark one of: **PASS** | **FAIL** | **NOT VERIFIED**

---

### Backend Tests
- [ ] **PASS** Full backend test suite passes: `python -m pytest tests/ -v -o asyncio_mode=auto`

### Frontend
- [ ] **PASS** TypeScript check passes: `npx tsc --noEmit`
- [ ] **PASS** Production build passes: `npm run build`

### Security
- [ ] **NOT VERIFIED** Security scan passes (detect-secrets)
- [ ] **NOT VERIFIED** Dependency vulnerability scan passes (safety/pip-audit)
- [ ] **PASS** No hardcoded secrets in source code (SecretStr throughout, no os.environ access)
- [ ] **PASS** TLS verification enforced on all outbound connections (ssl=False removed)
- [ ] **PASS** CORS configured with explicit origins (no wildcard in production)
- [ ] **PASS** Security headers enabled (HSTS, XFO, CSP, Permissions-Policy, Referrer-Policy)
- [ ] **PASS** Rate limiting enforced on auth endpoints (login, register, refresh, forgot-password, reset-password, MFA verify/recovery, MFA enable/disable)
- [ ] **PASS** TrustedHostMiddleware configured (configurable via TRUSTED_HOSTS setting)
- [ ] **PASS** Request body size limit (1MB)
- [ ] **PASS** UTR submission rate-limited (5/minute per user)
- [ ] **PASS** AES-GCM encryption correct (random 12-byte nonce, authenticated cipher)
- [ ] **PASS** Sensitive data redacted from logs (SensitiveDataFilter covers 22 fields)
- [ ] **OPEN** AI prompt injection / output validation not yet implemented (ai_provider.py)
- [ ] **OPEN** Email enumeration via timing side-channel in authenticate() (auth.py:63-65)
- [ ] **OPEN** /logout revokes all sessions (no single-session logout)
- [ ] **OPEN** No access token denylist/revocation mechanism
- [ ] **OPEN** HS256 symmetric JWT (single key compromise = total auth bypass)

### Database
- [ ] **PASS** Database migrations verified: `python -m alembic upgrade head`
- [ ] **PASS** Migration rollback verified: `python -m alembic downgrade -1`
- [ ] **NOT VERIFIED** PostgreSQL-specific migration test (tested with SQLite)
- [ ] **PASS** Connection pooling configured (pool_pre_ping=True, pool_recycle=3600)
- [ ] **PASS** Composite indexes added for common query patterns

### Backup & Recovery
- [ ] **NOT VERIFIED** Backup procedure documented and tested
- [ ] **NOT VERIFIED** Restore procedure documented and tested
- [ ] **NOT VERIFIED** Backup integrity verification documented

### Deployment
- [ ] **NOT VERIFIED** HTTPS configured
- [ ] **NOT VERIFIED** Reverse proxy (nginx/Caddy) configured
- [ ] **NOT VERIFIED** Environment variables set in production
- [ ] **NOT VERIFIED** Health endpoints verified on production infrastructure

### External Providers
- [ ] **NOT VERIFIED** Real AI provider verified (OpenAI/Anthropic)
- [ ] **NOT VERIFIED** Threat intelligence providers verified (VirusTotal, etc.)

### Features
- [ ] **PASS** Authentication (register, login, refresh, logout, change-password, email verification)
- [ ] **PASS** MFA (setup, enable, verify, disable, recovery codes, session-based MFA at login)
- [ ] **PASS** Payment verification (UTR submission, admin verify/reject, payment history)
- [ ] **PASS** Subscription entitlements (tier-gated AI usage limits)
- [ ] **PASS** Threat analysis (URL, domain, IP, hash, DNS, HTTP, TLS)
- [ ] **PASS** AI analysis (OpenAI, Anthropic, Mock providers)
- [ ] **PASS** Investigations workspace (CRUD, notes, tags, analyses)
- [ ] **PASS** Reports (generate, PDF export, JSON export, versioning)
- [ ] **PASS** Dashboard metrics (threat summary, recent activity, AI usage)
- [ ] **PASS** Notifications (list, mark read, mark all read, dismiss)
- [ ] **PASS** User isolation / IDOR protection (all endpoints scoped to current_user.id)

### Observability
- [ ] **PASS** Request ID included in all responses
- [ ] **PASS** Structured JSON logging configured
- [ ] **PASS** Request duration logged
- [ ] **PASS** Security events logged (401, 403, 429)
- [ ] **PASS** Sentry SDK configured (settings.SENTRY_DSN, conditional on env)
- [ ] **PASS** Config validation on startup (checks SECRET_KEY, ENCRYPTION_KEY length in production)
- [ ] **PASS** AI provider validated on startup (no mock in production)

### Operational
- [ ] **PASS** Rate limiting active (slowapi integrated)
- [ ] **PASS** Request body size limit (1MB max)
- [ ] **PASS** PDF generation runs in thread executor (non-blocking)
- [ ] **PASS** bcrypt password hashing runs in thread executor (non-blocking)
- [ ] **PASS** Health endpoints available (/health/live, /health/ready, /health)
- [ ] **NOT VERIFIED** Rollback procedure tested on staging
- [ ] **NOT VERIFIED** Deployment procedure tested on staging

### Sign-off
- [ ] **NOT COMPLETED** Release approved

---

## Current Status: **PARTIALLY PRODUCTION-READY** [Updated: Phase 9 Complete]

**Passed (215/215 tests, 0 TS errors, production build OK):**
- Full backend test suite (215 passed, 35 warnings — passlib bcrypt deprecation only)
- Frontend TypeScript (0 errors), production build (363 KB gzipped: 108 KB)
- **Security fixes applied:** TLS verification on all outbound connections (critical), rate limiting on all auth-sensitive endpoints (MFA verify/recovery, refresh, forgot-password, reset-password, MFA enable/disable), static imports replacing `__import__`, configurable TrustedHostMiddleware, UTR submission rate-limited (5/min), X-Forwarded-For trust via TRUSTED_PROXIES setting, SQLite-compatible pool config
- Database connection pooling (pool_pre_ping, pool_recycle=3600)
- Composite indexes (14 indexes across 7 tables)
- All async operations (PDF, bcrypt) wrapped in thread executor
- Security headers, CSP, CORS with explicit origins
- Request body size limit (1MB), slowapi rate limiting active

**Known open security items (non-blocking for controlled launch, plan to address in post-launch sprint):**
1. AI prompt injection / output validation (ai_provider.py)
2. Email enumeration timing side-channel in authenticate()
3. /logout revokes all sessions (no single-session logout)
4. No access token denylist/revocation
5. HS256 symmetric JWT (migrate to RS256/ES256)

**Not verified (require production infrastructure — no PostgreSQL, domain, or provider API keys available):**
- Real PostgreSQL deployment and migration chain (verified against SQLite only)
- HTTPS/TLS termination and reverse proxy
- Backup/restore procedure
- Real AI provider (OpenAI/Anthropic) integration
- Real threat intelligence providers (VirusTotal, AbuseIPDB, URLhaus)
- Staging deployment and rollback procedure
- Load testing under realistic production traffic

**Blocking items for PRODUCTION-READY status:**
1. Deploy to staging environment with PostgreSQL
2. Test migration chain on PostgreSQL
3. Configure HTTPS and reverse proxy (nginx/Caddy)
4. Verify real AI and threat intel provider integrations with live API keys
5. Test backup and restore procedure
6. Address remaining open security items (AI injection, timing side-channel, session revoke, token denylist)
7. Run load test to validate connection pooling and async performance
