# Sentinel Production Runbook

## 1. Deployment

### Prerequisites
- Python 3.13+
- Node.js 20+
- PostgreSQL 16+
- Docker (optional, for containerized deployment)

### Backend Deployment
```bash
cd backend
pip install -r requirements.txt
cp .env.example .env
# Edit .env with production values
python -m alembic upgrade head
uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 4
```

### Frontend Build
```bash
cd frontend
npm ci
npm run build
# Serve dist/ directory via nginx or CDN
```

## 2. Configuration

Required environment variables:
- `SECRET_KEY` - 32+ character random string
- `ENCRYPTION_KEY` - 32+ character random string
- `DATABASE_URL` - PostgreSQL connection string
- `ENVIRONMENT` - `production` (enables production safeguards)

Optional but recommended:
- `CORS_ORIGINS` - comma-separated allowed origins
- `RATE_LIMIT_ENABLED` - enable rate limiting (default: true)
- `AI_API_KEY` - API key for AI provider
- `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `URLHAUS_API_KEY` - threat intel provider keys

## 3. Database Migrations

### Apply pending migrations
```bash
cd backend
python -m alembic upgrade head
```

### Check migration status
```bash
python -m alembic current
python -m alembic history  # show all migrations
python -m alembic check    # check for unapplied migrations
```

### Rollback (last migration only)
```bash
python -m alembic downgrade -1  # revert one step
python -m alembic downgrade <revision>  # revert to specific revision
```

### Rollback policy
- Only downgrade in controlled maintenance windows
- Always backup before downgrade
- Test rollback on staging first

## 4. Backup

### PostgreSQL backup
```bash
pg_dump -h <host> -U sentinel -d sentinel -F c -f sentinel_backup_$(date +%Y%m%d).dump
```

### Backup schedule
- Full database backup: daily
- Transaction log backup: every 30 minutes (if WAL archiving enabled)
- Retention: 30 days daily, 12 monthly

## 5. Restore

### Verify backup integrity
```bash
pg_restore -l sentinel_backup_20260725.dump > /dev/null 2>&1 && echo "Valid" || echo "Corrupt"
```

### Full restore
```bash
createdb sentinel_restore
pg_restore -d sentinel_restore -F c sentinel_backup_20260725.dump
python -m alembic upgrade head  # apply any post-backup migrations
```

## 6. Health Checks

| Endpoint | Purpose | Expected |
|----------|---------|----------|
| `GET /health/live` | Liveness probe | `{"status": "alive"}` |
| `GET /health/ready` | Readiness probe | `{"status": "ready", "database": "connected"}` |
| `GET /health` | Full health check | `{"status": "healthy", "database": "connected"}` |

### Kubernetes probes
```yaml
livenessProbe:
  httpGet: { path: /health/live, port: 8000 }
  initialDelaySeconds: 10, periodSeconds: 30
readinessProbe:
  httpGet: { path: /health/ready, port: 8000 }
  initialDelaySeconds: 5, periodSeconds: 15
```

## 7. Monitoring

### Logs
- Format: JSON structured logging
- Fields: `request_id`, `method`, `path`, `status_code`, `duration_ms`
- Security events (401, 403, 429) logged at WARNING level

### Metrics to monitor
- Request latency (p50, p95, p99)
- Error rate (5xx responses)
- Database connection pool utilization
- AI provider latency and error rate
- Threat intelligence provider health
- Rate limit events

## 8. Incident Response

### Application unavailable
1. Check `/health` endpoint
2. Check database connectivity
3. Check process is running
4. Review recent deployment/configuration changes
5. Restart application: `systemctl restart sentinel`

### Database outage
1. Check `pg_isready`
2. Review PostgreSQL logs
3. Check disk space and connection count
4. Failover to replica if available
5. Restore from backup if data corruption

### AI provider outage
1. Platform degrades gracefully - skips AI analysis, shows "AI unavailable"
2. Check provider status page
3. Verify API key hasn't expired
4. Reduce AI_RATE_LIMIT_REQUESTS_PER_MINUTE if being throttled

### Threat intelligence provider outage
1. Each provider failure is isolated - other providers continue
2. After 5 consecutive failures, provider enters 60s cooldown
3. Platform reports provider as "unavailable" in analysis results
4. No false "safe" conclusions are made

## 9. Secret Rotation

### Rotate SECRET_KEY and ENCRYPTION_KEY
1. Generate new keys: `openssl rand -hex 32`
2. Update .env file
3. Restart application
4. All existing sessions will be invalidated (users must re-login)
5. MFA secrets encrypted with old ENCRYPTION_KEY must be re-set up

### Rotate API keys (AI, threat intel providers)
1. Update .env file with new key
2. Restart application
3. No user impact - keys are loaded at startup

## 10. Admin Access Recovery

If admin account is locked out:
1. Connect to database
2. Reset failed login attempts: `UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE email = 'admin@example.com';`
3. If MFA is locked: `UPDATE mfa_settings SET is_enabled = false WHERE user_id = '<admin-uuid>';`
