# Ouroboros Sentinel — Institutional Zero-Cost Production Runbook

## 1. Zero-Cost Zero-Trust Autopilot Architecture ($0/month)
- **Compute**: Oracle Cloud Always-Free ARM64 (`VM.Standard.A1.Flex`, 4 OCPU / 24 GB RAM) provisioned via `infra/scripts/oci_capacity_hunter.sh`.
- **Network / Ingress**: **Zero open inbound HTTP ports** — Sentinel binds strictly to `127.0.0.1:8000` and receives traffic exclusively through an outbound **Cloudflare Tunnel (`cloudflared`)** (`infra/cloudflared/config.yml`).
- **Persistence**: Local **SQLite WAL ledger** (`/var/lib/ouroboros-sentinel/ledger.db`) keeps EIP-712 nonces strictly monotonic across restarts with zero managed database cost.
- **Process Supervision**: Hardened `systemd` unit (`DynamicUser=yes`, `ProtectSystem=strict`, `NoNewPrivileges=true`, `Restart=always`) or non-root read-only Docker container.
- **CI/CD**: GitHub Actions (`.github/workflows/ci.yml`) runs unit tests, EIP-712 self-test, and Ouroboros's own AST/PEP8/CWE gate on every commit.

## 2. Production Secrets Checklist (Fail-Closed)
When `OUROBOROS_ENV=production`, the server **refuses to start** unless all four checks pass (`python -m ouroboros_sentinel --check-config`):
1. `GITHUB_WEBHOOK_SECRET` >= 32 chars (matches GitHub repository webhook secret).
2. `OUROBOROS_ORACLE_SECRET` >= 32 chars (unique signing key, never the default).
3. `OUROBOROS_API_KEY` >= 24 chars (required via `X-API-Key` or `Authorization: Bearer` on `/audit`, `/oracle/attest`, `/metrics`, and `/attestations`).
4. `OUROBOROS_LEDGER_DB` points to persistent disk (e.g. `/var/lib/ouroboros-sentinel/ledger.db`).

## 3. Cloudflare Tunnel (`cloudflared`) Setup
```bash
cloudflared tunnel login
cloudflared tunnel create ouroboros-antigravity-sentinel
cloudflared tunnel route dns ouroboros-antigravity-sentinel sentinel.ouroboros-node.xyz
sudo cp infra/cloudflared/config.yml /etc/cloudflared/config.yml
sudo cloudflared service install
sudo systemctl enable --now cloudflared
```

## 4. Security Controls Enabled
- **HMAC-SHA256** constant-time verification on `POST /webhook/github`.
- **API Key** constant-time authentication on `/audit`, `/oracle/attest`, `/metrics`, `/attestations`.
- **Per-IP Token-Bucket Rate Limiting** (`OUROBOROS_RATE_LIMIT_RPM`, default 120 RPM, honors `CF-Connecting-IP`).
- **Payload Size Cap** (`OUROBOROS_MAX_BODY_BYTES`, default 1 MiB -> `413 Payload Too Large`).
- **Security Headers**: `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`, `X-Request-Id`.
- **Observability**: Structured JSON logs to stderr + Prometheus `/metrics` + `/livez` and `/readyz` probes.

## 5. On-Chain Cryptographic Upgrade Path (Next Milestone)
`OuroborosEIP712Oracle` currently stays 100% stdlib zero-dependency by emitting EIP-712 typed structured data + `HMAC-SHA256` oracle proof. For direct on-chain `ecrecover` smart-contract verification on Base Mainnet (8453), integrate `eth-account` / AWS KMS / HashiCorp Vault secp256k1 signing against the `eip712_digest`.
