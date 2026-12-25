# Ouroboros Sentinel v2.2

[![Ouroboros Sentinel](https://sentinel.ouroboros-sentinel.workers.dev/badge/nedjmekqr/ouroboros-sentinel.svg)](https://sentinel.ouroboros-sentinel.workers.dev/verify/1)

Zero-dependency **Base Mainnet (Chain ID 8453)** Security Oracle, deterministic **7-CWE Python AST Auditor**, **MCP Server**, and **HTTP 402 (`x402`)** machine-payable audit endpoint running on Cloudflare Python Workers + D1.

## Live Edge Services

| Surface | Live URL |
|---|---|
| **Zero-Signup Public GitHub PR / File Scanner** | https://sentinel.ouroboros-sentinel.workers.dev/scan |
| **Hall of Proof Security Leaderboard** | https://sentinel.ouroboros-sentinel.workers.dev/leaderboard |
| **Investor & Due-Diligence Trust Page** | https://sentinel.ouroboros-sentinel.workers.dev/trust/nedjmekqr/ouroboros-sentinel |
| **Machine-Readable Reputation API** | `GET https://sentinel.ouroboros-sentinel.workers.dev/api/v1/reputation/<org>/<repo>` |
| **HTTP 402 (`x402`) Paid Oracle (`$1.00` Base USDC)** | `POST https://sentinel.ouroboros-sentinel.workers.dev/x402/audit` |
| **10-Second Drop-In GitHub Action** | `https://sentinel.ouroboros-sentinel.workers.dev/ci/sentinel.yml` |
| **AI-Agent Discovery** | `/llms.txt` · `/openapi.json` |

## 7 Institutional CWE Checks (Deterministic Python `ast`)

| CWE | Severity | What It Catches |
|---|---|---|
| **CWE-798** | CRITICAL | Hardcoded 64-hex EVM private keys & API secret prefixes (`sk-proj-`, `ghp_`, `AKIA`) |
| **CWE-94** | CRITICAL | Dynamic `eval()` / `exec()` code injection |
| **CWE-78** | CRITICAL/HIGH | `os.system()`, `os.popen()`, `subprocess.*(..., shell=True)` |
| **CWE-89** | HIGH | SQL injection via f-string / string-formatted `.execute()` calls |
| **CWE-502** | HIGH | Unsafe deserialization (`pickle.loads`, `marshal.loads`, `yaml.load` without `SafeLoader`) |
| **CWE-862** | HIGH | Missing authorization on mutating HTTP routes & handlers |
| **CWE-639** | HIGH | IDOR direct lookups (`get_by_id`, `filter_by`, etc.) without ownership checks |

Every audit emits a signed **EIP-712 `AuditAttestation`** envelope with a monotonic nonce, SHA-256 diff hash, security grade (`A+`–`F`), and live SVG README badge.

## 5-Second Zero-Install Remote MCP Setup (Claude Code / Cursor / Antigravity)

Connect directly to the hosted Cloudflare Edge MCP server (**no `git clone`, no `pip install`**):

```bash
claude mcp add --transport http ouroboros https://sentinel.ouroboros-sentinel.workers.dev/mcp
```

Or add the remote URL to Cursor / Antigravity MCP config (`https://sentinel.ouroboros-sentinel.workers.dev/mcp`). Local stdio fallback is also available via `python -m ouroboros_sentinel.mcp_server` (see `server.json` and [docs/MCP_AND_X402_INTEGRATION.md](docs/MCP_AND_X402_INTEGRATION.md)).

Tools exposed (6): `audit_python_code`, `scan_github_pr`, `check_repo_reputation`, `verify_before_install`, `pin_mcp_manifest` (Cryptographic MCP Rug-Pull Firewall), and `x402_paid_audit`.

## HTTP 402 (`x402`) Machine-Payable Base USDC Oracle

```bash
# 1. Trigger HTTP 402 Payment Required ($1.00 USDC on Base Mainnet 8453)
curl -i -X POST https://sentinel.ouroboros-sentinel.workers.dev/x402/audit \
  -H "Content-Type: application/json" \
  -d '{"github_url":"https://github.com/Polymarket/agents/blob/main/agents/application/trade.py"}'

# 2. Retry with X-Payment-Tx: <0x_base_tx_hash> to receive the verified EIP-712 attestation
```

## Quick Start (Local Development & Tests)

```bash
# Run full unittest suite (37/37 tests)
PYTHONPATH=src python -m unittest discover -s tests -v

# Audit a Python file or unified diff
PYTHONPATH=src python -m ouroboros_sentinel --audit src/ouroboros_sentinel/auditor/engine.py

# Run CEO live ops monitor
python infra/scripts/monitor_ops.py
```
