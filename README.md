# Wathiq (ACCP) — AI-Powered Cybercrime Reporting Platform

<p align="center">
  <img src="https://img.shields.io/badge/Platform-ASP.NET_Core-512BD4?style=for-the-badge&logo=dotnet&logoColor=white" alt="ASP.NET Core" />
  <img src="https://img.shields.io/badge/Security-Zero--Trust_%26_OWASP-10B981?style=for-the-badge" alt="Zero-Trust & OWASP" />
  <img src="https://img.shields.io/badge/Encryption-AES--256--GCM_%2B_HKDF-1E40AF?style=for-the-badge" alt="AES-256-GCM" />
  <img src="https://img.shields.io/badge/Tests-316%2F316_Passing-16A34A?style=for-the-badge" alt="316 Tests Passing" />
</p>

**Wathiq (ACCP)** is a secure, AI-assisted cybercrime intake, case management, and digital evidence handling platform built on **ASP.NET Core**, **SQL Server**, and an isolated local **LLM Gateway**. The system is engineered around **Zero-Trust security principles**, end-to-end encryption of sensitive case data and evidence, Arabic-aware PII redaction, and strict defense-in-depth controls.

---

## Architecture Overview

The repository follows a Clean Architecture layout under `ACCP/` (`ACCP/ACCP.slnx`) alongside an isolated containerized security stack in `infra/`:

```text
AI-Powered-Cybercrime-Reporting-Platform/
├── ACCP/
│   ├── ACCP.Domain/              # Core domain entities, case lifecycle & security primitives
│   ├── ACCP.Application/         # Use cases, intake orchestration, authorization & access policies
│   ├── ACCP.Infrastructure/      # EF Core / SQL Server, AES-256-GCM + HKDF, Vault/KMS, ClamAV, sanitizers
│   ├── ACCP.Web/                 # ASP.NET Core web app, Zero-Trust middleware, 2FA, CSP & rate limiting
│   ├── ACCP.OllamaGateway/       # Isolated local LLM gateway (127.0.0.1:11435) with host allowlist & strict JSON
│   ├── ACCP.Tests/               # Automated security, cryptography & integration test suite (316 tests)
│   ├── SQL/                      # SQL Server hardening scripts & tamper-prevention triggers
│   ├── SECURITY_PENTEST_GUIDE.md # Zero-Trust verification & Kali Linux penetration testing guide
│   └── SCALABILITY_AND_DB_SECURITY.md # Column-level encryption, EXIF stripping & DoS resilience docs
├── infra/
│   ├── docker-compose.security.yml # Segmented VPC stack (public_edge Nginx WAF + private_backend)
│   ├── nginx/                    # TLS 1.3 WAF & reverse proxy configuration
│   ├── vault/                    # HashiCorp Vault KMS configuration
│   └── README_SECURITY_STACK.md  # Infrastructure security deployment guide
└── tools/
    └── training/                 # Model/data training utilities
```

---

## Security Architecture & Zero-Trust Controls

Wathiq has undergone **6 sequential OWASP security hardening batches** ([PR #2](https://github.com/jtmx3/AI-Powered-Cybercrime-Reporting-Platform/pull/2) & [PR #3](https://github.com/jtmx3/AI-Powered-Cybercrime-Reporting-Platform/pull/3)), implementing production-grade security controls across every tier:

| Layer | Implemented Controls |
| :--- | :--- |
| **Cryptography & KMS** | **AES-256-GCM** authenticated encryption across **9 sensitive columns in 5 SQL tables** plus all evidence files at rest; per-purpose key isolation via unified **HKDF-SHA256** + custom AAD; **HashiCorp Vault / Azure Key Vault** KMS-backed ASP.NET DataProtection; fail-closed decryption (no plaintext fallback). |
| **AI / LLM Safety & Privacy** | **`IntakePromptGuard`** with Unicode NFKC normalization, tag escaping, and output validation; **Arabic-aware PII masking** and audit email minimization; isolated `ACCP.OllamaGateway` with remote host allowlist and strict JSON parsing. |
| **Evidence & Malware Defense** | Magic-byte validation, heuristic polyglot detection, **ClamAV** fail-closed scanning posture, PDF `/Encrypt` & `/AcroForm`/compressed stream inspection, pure C# audio metadata stripping, and **JPEG/PNG EXIF/GPS/XMP/ICC stripping** before hashing (`SHA-256`) and encrypting. |
| **Auth, Sessions & Audit Integrity** | Mandatory Officer 2FA with recovery codes; `HttpOnly`, `Secure`, `SameSite=Strict`, `__Host-`-prefixed auth, MFA, and antiforgery cookies; 12-character minimum password policy; non-enumerating login/register/lockout flows; SQL Server **`TR_AuditLogs_PreventTampering`** trigger + **`sp_getapplock`** serialized hash-chained audit logs. |
| **Network & DoS Resilience** | Segmented Docker VPC (`public_edge` Nginx TLS 1.3 WAF + `private_backend` internal-only network); pre-auth `UseRateLimiter()`; Kestrel Slowloris & connection caps; `SemaphoreSlim(16)` bulkhead for heavy evidence uploads; strict CSP & HSTS (`includeSubDomains; preload`). |

### Verification Status
- **Automated Tests (`ACCP.Tests`):** `316 / 316` passed · `0` failed · `0` skipped · `0` compiler warnings (`dotnet test ACCP/ACCP.slnx -c Release`)
- **Dependency Audit:** `0` vulnerable transitive NuGet packages (`NuGetAuditMode=all`)
- **EF Core Model Integrity:** `HasPendingModelChanges() == false`

---

## Security Documentation

- [Zero-Trust Hardening & Kali Linux Penetration Testing Guide (`ACCP/SECURITY_PENTEST_GUIDE.md`)](ACCP/SECURITY_PENTEST_GUIDE.md)
- [Database Encryption, EXIF Sanitization & Scalability Guide (`ACCP/SCALABILITY_AND_DB_SECURITY.md`)](ACCP/SCALABILITY_AND_DB_SECURITY.md)
- [Isolated Security Infrastructure Stack (`infra/README_SECURITY_STACK.md`)](infra/README_SECURITY_STACK.md)

---

## Quick Start & Verification

### 1. Run Automated Security & Unit Tests
```bash
dotnet test ACCP/ACCP.slnx -c Release
```

### 2. Launch the Isolated Security Stack (Nginx TLS 1.3 WAF + Vault KMS + SQL Server + Web)
Generate a local TLS 1.3 development certificate once:
```powershell
# Windows (PowerShell)
.\infra\nginx\Generate-DevCert.ps1
```
Start the segmented stack (add `--profile av` with `WATHIQ_CLAMAV_ENABLED=true` to enable ClamAV):
```powershell
docker compose -f infra/docker-compose.security.yml up -d --build
```

For production key provisioning (`ACCP_DATA_ENCRYPTION_KEY` / HashiCorp Vault KMS), database hardening (`ACCP/SQL/SSMS_Security_Hardening.sql`), and attack simulation steps, refer to [`ACCP/SECURITY_PENTEST_GUIDE.md`](ACCP/SECURITY_PENTEST_GUIDE.md).

---

## Team & Roles

| Contributor | Role & Key Contributions |
| :--- | :--- |
| [**@jtmx3**](https://github.com/jtmx3) | Repository Owner & Core Platform Developer |
| [**@hodifa6789-jpg**](https://github.com/hodifa6789-jpg) | Core Platform & Feature Developer |
| [**@RabeeAlBeetawi**](https://github.com/RabeeAlBeetawi) | **Security Lead** — Zero-Trust architecture, OWASP hardening (Batches 1–6), AES-256-GCM & HKDF cryptography, Vault KMS integration, LLM prompt guard, Arabic PII masking, evidence sanitization, threat modeling & security testing ([PR #2](https://github.com/jtmx3/AI-Powered-Cybercrime-Reporting-Platform/pull/2), [PR #3](https://github.com/jtmx3/AI-Powered-Cybercrime-Reporting-Platform/pull/3)) |
