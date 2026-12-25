# Security Policy — Ouroboros Sentinel

## Supported Versions

| Version | Supported |
|---|---|
| `v3.0` (Cloudflare Edge + 10-Check AST Engine) | Yes |
| `v2.2` | Yes |
| `< 2.2` | No |

## Architecture & Credential Handling

- **Zero Secrets in Source:** No API keys, webhook HMAC secrets, oracle signing secrets, or EVM private keys are stored in this repository.
- **Encrypted Edge Secrets:** Production secrets (`OUROBOROS_API_KEY`, `OUROBOROS_ORACLE_SECRET`, `GITHUB_WEBHOOK_SECRET`) are stored exclusively as encrypted Cloudflare Worker `secret_text` bindings.
- **Constant-Time Verification:** All API key (`X-API-Key` / `Bearer`) and GitHub webhook (`X-Hub-Signature-256`) comparisons use `hmac.compare_digest`.
- **On-Chain Replay Protection:** All Base Mainnet (`eip155:8453`) USDC `x402` and retainer settlements verify ERC-20 `Transfer` logs directly via RPC and enforce unique `tx_hash` deduplication in Cloudflare D1.
- **Verified Base Mainnet Treasury Address:** `0x525f743991Ec6de052e3A4706Dc2C138795c513f`

## Reporting a Vulnerability

Please report security vulnerabilities responsibly via GitHub Security Advisories on this repository rather than opening a public issue. Include reproduction steps and affected file/line numbers; we aim to acknowledge reports within 24 hours.
