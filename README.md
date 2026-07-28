# 🛡️ Sentinel-AI

> **Production-grade AI-powered cybersecurity platform for intelligent threat analysis, investigation, and security operations.**

![Python](https://img.shields.io/badge/Python-3.12+-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Latest-green)
![React](https://img.shields.io/badge/React-Latest-61DAFB)
![License](https://img.shields.io/badge/License-Apache%202.0-blue)
![Status](https://img.shields.io/badge/Status-Production%20Ready-success)

---

## Overview

Sentinel is an AI-powered cybersecurity platform designed to assist security analysts, researchers, SOC teams, and organizations in performing intelligent threat analysis and investigation.

It combines multiple intelligence sources, deterministic analysis, AI-assisted reporting, investigation workflows, and enterprise-grade authentication into a unified platform.

---

## Features

### Threat Intelligence

* URL Analysis
* Domain Analysis
* IP Analysis
* File Hash Analysis
* Evidence-based Risk Scoring
* Provider Correlation
* Confidence Calculation

### AI Threat Analyst

* Evidence-grounded AI responses
* Prompt injection protection
* AI output validation
* Provider abstraction
* Explainable analysis

### Investigation Workspace

* Investigation management
* Notes
* Tags
* Analysis linking
* Timeline support

### Authentication & Security

* JWT Authentication
* Multi-Factor Authentication (TOTP)
* Recovery Codes
* Session Management
* Token Revocation
* Password Security
* Audit Logging

### Subscription System

* UTR Verification
* Subscription Plans
* Feature Entitlements
* Payment Review Workflow

### Reports

* PDF Export
* JSON Export
* Investigation Reports

---

## Security

Sentinel follows a defense-in-depth approach.

Highlights include:

* SSRF protection
* CSP security headers
* Rate limiting
* Request validation
* AES-256 encryption
* JWT authentication
* MFA
* Structured audit logs
* Sensitive data redaction
* Secure AI integration
* Threat intelligence provider isolation

---

## Technology Stack

### Backend

* Python
* FastAPI
* SQLAlchemy
* Alembic
* PostgreSQL

### Frontend

* React
* TypeScript
* Vite
* Tailwind CSS

---

## Project Structure

```text
backend/
frontend/
docs/
tests/
.github/
```

---

## Installation

```bash
git clone https://github.com/rishabhks651-byte/Sentinel-AI.git

cd Sentinel-AI
```

Backend

```bash
cd backend

pip install -r requirements.txt

alembic upgrade head

uvicorn app.main:app --reload
```

Frontend

```bash
cd frontend

npm install

npm run dev
```

---

## Configuration

Create a `.env` file using `.env.example`.

Configure:

* Database
* JWT Secrets
* Encryption Key
* AI Provider
* Threat Intelligence Providers
* SMTP (optional)

---

## Testing

Backend

```bash
pytest
```

Frontend

```bash
npm run build
```

---

## CI

GitHub Actions automatically performs:

* Linting
* Type Checking
* Unit Tests
* Migration Validation
* Security Scanning

---

## Documentation

* SECURITY.md
* DEPLOYMENT.md
* RUNBOOK.md
* RELEASE_CHECKLIST.md

---

## Roadmap

* Threat Intelligence Expansion
* Additional AI Providers
* Enhanced Investigation Workflows
* More Intelligence Integrations
* Performance Optimizations

---

## Contributing

Contributions are welcome.

Please open an issue before submitting major changes.

---

## License

Copyright © 2026 Rishabh Kumar Singh

Licensed under the Apache License, Version 2.0.

See the `LICENSE` file for details.

---

## Disclaimer

Sentinel is intended for defensive cybersecurity, security research, threat analysis, and authorized security operations only.

Users are responsible for ensuring compliance with applicable laws, regulations, and organizational policies.

---

**Built with security, transparency, and reliability in mind.**
