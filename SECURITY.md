# Security Policy — Ouroboros Sentinel

## Supported Versions

| Version | Supported |
|---|---|
| `v3.12.x` (Current Release — `OS-SEALED-01` Rev 1.5 + DSSE / in-toto v1 + 17-Rule `ORS-1.1` Engine) | Yes |
| `v3.11.x` | Security fixes only |
| `v3.10.x` | Security fixes only |
| `< 3.10` | No |

## Architecture & Credential Handling

- **Zero Secrets in Source:** No API keys, webhook HMAC secrets, ES256 signing keys, or EVM private keys are stored in this repository.
- **Encrypted Edge Secrets:** Production secrets (`OUROBOROS_API_KEY`, `OUROBOROS_ES256_PRIVATE_JWK`, `GITHUB_WEBHOOK_SECRET`) are stored exclusively as encrypted Cloudflare Worker secrets.
- **Offline Cryptographic Verification:** All Trust Passports are signed with ECDSA P-256 (ES256) in DSSE / in-toto v1 envelopes and verifiable offline against `https://ouroboros-sentinel.dev/.well-known/jwks.json` and `https://ouroboros-sentinel.dev/.well-known/revocations.json`.
- **Constant-Time Verification:** All API key (`X-API-Key` / `Bearer`) and GitHub webhook (`X-Hub-Signature-256`) comparisons use `hmac.compare_digest`.

## Reporting a Vulnerability

If you discover a security vulnerability in Ouroboros Sentinel (CLI, MCP server, stdio proxy, GitHub Action, or hosted edge verifier), please report it privately rather than opening a public issue:

- **Private Advisory (Preferred):** https://github.com/nedjmekqr/ouroboros-sentinel/security/advisories/new
- **Security Contact Email:** `security@ouroboros-sentinel.dev`
- **Trust & Key-Custody Documentation:** https://ouroboros-sentinel.dev/trust-center

## Coordinated Vulnerability Disclosure Timeline

- **Initial Acknowledgement:** Within 24 hours of receipt.
- **Severity Triage & Reproduction:** Within 72 hours of receipt.
- **Remediation & Coordinated Release:** Target 7 days for Critical/High findings; standard 90-day coordinated disclosure window.
- **Key Compromise Runbook:** Published at https://ouroboros-sentinel.dev/methodology.
