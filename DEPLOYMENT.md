# Sentinel Deployment Guide

## Architecture

```
Internet
  |
  | HTTPS
  v
Reverse Proxy (Nginx / Caddy / Cloudflare)
  |
  | HTTP (localhost)
  v
FastAPI Backend (port 8000)
  |
  | SQL
  v
PostgreSQL (port 5432)
```

Frontend (Vite build) is served as static files via the reverse proxy or a CDN.

## Prerequisites

- Python 3.13+
- PostgreSQL 16+
- Node.js 20+ (for frontend builds)
- A verified AI provider API key (OpenAI or Anthropic)

## Environment Variables

### Required

| Variable | Description |
|---|---|
| `SECRET_KEY` | At least 64-char hex string for JWT signing |
| `ENCRYPTION_KEY` | At least 64-char hex string for encryption |
| `DATABASE_URL` | Async PostgreSQL connection string |
| `CORS_ORIGINS` | Comma-separated allowed origins (no wildcard) |
| `AI_PROVIDER` | `openai` or `anthropic` (not `mock` or `none`) |
| `AI_API_KEY` | Provider API key |

### Security requirements enforced at startup

- `SECRET_KEY` ≥ 32 chars in production
- `ENCRYPTION_KEY` ≥ 32 chars in production
- `CORS_ORIGINS` must not contain `*` in production
- `AI_PROVIDER` must not be `mock` or `none` in production
- `AI_API_KEY` is required when `AI_PROVIDER` is `openai` or `anthropic`

If any validation fails, the application exits immediately in production mode.

## PostgreSQL Setup

```bash
createdb sentinel
createuser sentinel --pwprompt
psql sentinel -c "GRANT ALL PRIVILEGES ON DATABASE sentinel TO sentinel;"
```

## Migration Execution

```bash
cd backend
# Set DATABASE_URL to sync PostgreSQL URL (without +asyncpg):
export DATABASE_URL=postgresql+asyncpg://sentinel:password@localhost:5432/sentinel

# Run migrations
alembic upgrade head

# Verify
alembic check
```

Migrations are designed for PostgreSQL. The three migrations apply in order:
1. `0001` - Initial schema (payment_records, is_admin)
2. `0002` - Threat analysis schema (usage_records, threat_analyses columns)
3. `0003` - AI analysis table (ai_analyses)

## Backend Startup

```bash
cd backend
python -m venv venv
venv\Scripts\activate    # Windows
pip install -r requirements.txt
python -m app.main       # Uses uvicorn internally
```

For production deployment, use a process manager:

```bash
pip install uvicorn
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 4
```

## Frontend Build

```bash
cd frontend
npm ci
npm run build
# Output in frontend/dist/ - serve via reverse proxy or CDN
```

## Reverse Proxy (Nginx Example)

```nginx
server {
    listen 443 ssl;
    server_name sentinel.example.com;

    ssl_certificate /path/to/cert.pem;
    ssl_certificate_key /path/to/key.pem;

    # Frontend static files
    root /var/www/sentinel/frontend/dist;
    index index.html;

    location /api/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location /health {
        proxy_pass http://127.0.0.1:8000;
    }

    # SPA fallback
    location / {
        try_files $uri $uri/ /index.html;
    }
}
```

## Health Checks

| Endpoint | Purpose |
|---|---|
| `GET /health/live` | Liveness - returns `{"status":"alive"}` |
| `GET /health/ready` | Readiness - checks DB connectivity, returns 200 or 503 |
| `GET /health` | Combined health check with DB status |

## AI Provider Configuration

### OpenAI

```ini
AI_PROVIDER=openai
AI_MODEL=gpt-4o-mini
AI_API_KEY=sk-...
AI_API_BASE_URL=https://api.openai.com/v1
```

### Anthropic

```ini
AI_PROVIDER=anthropic
AI_MODEL=claude-3-haiku-20240307
AI_API_KEY=sk-ant-...
AI_API_BASE_URL=https://api.anthropic.com/v1
```

## Backup Procedures

### PostgreSQL

```bash
# Daily backup
pg_dump -Fc sentinel > sentinel_$(date +%Y%m%d).dump

# Retention: keep 30 daily, 12 monthly
find . -name "sentinel_*.dump" -mtime +30 -delete
```

### Restore

```bash
# Create clean database
createdb sentinel_restore

# Restore from backup
pg_restore -d sentinel_restore sentinel_20260725.dump

# Verify
psql sentinel_restore -c "SELECT count(*) FROM users;"
psql sentinel_restore -c "SELECT count(*) FROM ai_analyses;"
```

Always test restore on a separate database before restoring production.

## Rollback Procedure

```bash
# Rollback last migration
alembic downgrade -1

# Rollback to specific version
alembic downgrade 0002

# Re-apply
alembic upgrade head
```

## Monitoring

Structured JSON logs are emitted to stdout:
- Request logging with `request_id`, `method`, `path`, `status_code`, `duration_ms`
- Security events (401, 403, 429) with `ip`, `user_agent`
- AI provider calls with `provider`, `model`, `duration`, `status`, `error_category`
- All sensitive fields are automatically redacted (`[REDACTED]`)

## Security Notes

- `.env` is excluded from version control via `.gitignore`
- No secrets are logged (passwords, tokens, API keys are redacted)
- SSRF protection blocks private IP ranges and cloud metadata endpoints
- All responses include security headers (HSTS, X-Frame-Options, etc.)
- Rate limiting is applied to auth, MFA, and general endpoints
- MFA secrets are encrypted at rest
- Recovery codes are hashed (not stored in plaintext)
- Payment verification is admin-audited with full state machine
