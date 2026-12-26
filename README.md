# Ouroboros Sentinel v3.2

[![Ouroboros Sentinel](https://sentinel.ouroboros-sentinel.workers.dev/badge/nedjmekqr/ouroboros-sentinel.svg)](https://sentinel.ouroboros-sentinel.workers.dev/verify/1)
[![Glama MCP Server](https://glama.ai/mcp/servers/nedjmekqr/ouroboros-sentinel/badge)](https://glama.ai/mcp/servers/nedjmekqr/ouroboros-sentinel)
[![Install in Cursor](https://img.shields.io/badge/Install_in-Cursor-000000?style=flat&logo=cursor&logoColor=white)](cursor://anysphere.cursor-deeplink/mcp/install?name=ouroboros-sentinel&config=eyJ1cmwiOiJodHRwczovL3NlbnRpbmVsLm91cm9ib3Jvcy1zZW50aW5lbC53b3JrZXJzLmRldi9tY3AifQ==)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-nedjmekqr-ouroboros-sentinel-2aa5a81e/badge.svg)](https://www.tensorblock.co/mcp/servers/github-nedjmekqr-ouroboros-sentinel-2aa5a81e)


Zero-dependency **Base Mainnet (Chain ID 8453)** Security Oracle, deterministic **10-Check Python AST + 6-Check TypeScript/JS MCP Auditor**, **Cryptographic MCP Rug-Pull Firewall**, **GitHub Action (SARIF 2.1.0)**, and **HTTP 402 (`x402` v2)** machine-payable audit oracle running on Cloudflare Python Workers + D1.

## Live Edge Services

| Surface | Live URL |
|---|---|
| **Real-Time Telemetry Operations Console** | https://sentinel.ouroboros-sentinel.workers.dev/ |
| **Zero-Signup Public GitHub PR / File Scanner** | https://sentinel.ouroboros-sentinel.workers.dev/scan |
| **Zero-Install Hosted Remote MCP (Streamable HTTP)** | `https://sentinel.ouroboros-sentinel.workers.dev/mcp` |
| **Hall of Proof Security Leaderboard** | https://sentinel.ouroboros-sentinel.workers.dev/leaderboard |
| **Investor & Due-Diligence Trust Page** | https://sentinel.ouroboros-sentinel.workers.dev/trust/nedjmekqr/ouroboros-sentinel |
| **Live Telemetry & Reputation APIs** | `/api/v1/telemetry` · `/api/v1/reputation/<org>/<repo>` |
| **HTTP 402 (`x402` v2) Paid Oracle (`$0.02` / `$1.00` Base USDC)** | `POST /x402/mcp-check` · `POST /x402/audit` · `/.well-known/x402` |
| **AI-Agent Discovery** | `/llms.txt` · `/openapi.json` |

## 10 Deterministic Security Checks (Python AST + TypeScript/JS MCP)

| Check ID | Severity | What It Catches |
|---|---|---|
| **MCP-POISON** | CRITICAL | Indirect prompt-injection / exfiltration instructions hidden in MCP tool docstrings & descriptions |
| **CWE-798** | CRITICAL | Hardcoded 64-hex EVM private keys & API secret prefixes (`sk-proj-`, `ghp_`, `AKIA`) |
| **CWE-94** | CRITICAL | Dynamic `eval()`, `exec()`, `new Function()`, or dynamic code execution |
| **CWE-78** | CRITICAL/HIGH | `os.system()`, `os.popen()`, `subprocess.*(shell=True)`, `child_process.exec()` |
| **CWE-89** | HIGH | SQL injection via f-string / template-literal `.execute()` calls |
| **CWE-502** | HIGH | Unsafe deserialization (`pickle.loads`, `marshal.loads`, `yaml.load` without `SafeLoader`) |
| **CWE-862** | HIGH | Missing authorization on mutating HTTP routes (with FastAPI router-level `dependencies=[Depends(...)]` awareness) |
| **CWE-639** | HIGH | IDOR direct lookups (`get_by_id`, `filter_by`, etc.) without ownership checks |
| **CWE-22** | HIGH | Path traversal on file operations without `.resolve()` / containment checks |
| **CWE-918** | HIGH | SSRF on dynamic outbound HTTP requests (`requests`, `httpx`, `fetch`) without host allowlists |

Every audit emits a signed **EIP-712 `AuditAttestation`** envelope with a monotonic nonce, SHA-256 diff hash, security grade (`A+`–`F`), and live SVG README badge.

## 1-Minute GitHub Action (Native SARIF 2.1.0 Code Scanning)

Drop this into `.github/workflows/ouroboros-sentinel.yml` to block vulnerable PRs and upload native annotations into GitHub's **Security → Code Scanning** tab:

```yaml
name: Ouroboros Sentinel Security Gate
on: [pull_request]
permissions:
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: nedjmekqr/ouroboros-sentinel@main
        with:
          target: src
          format: sarif
          sarif_file: ouroboros-sentinel.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ouroboros-sentinel.sarif
```

## 5-Second Zero-Install Remote MCP Setup (Cursor / Claude Code / Antigravity)

Connect directly to the hosted Cloudflare Edge MCP server (**no `git clone`, no `pip install`**):

```bash
claude mcp add --transport http ouroboros https://sentinel.ouroboros-sentinel.workers.dev/mcp
```

Or click the **Install in Cursor** badge above, or use the local stdio server (`python -m ouroboros_sentinel.mcp_server`).

Tools exposed (6): `audit_python_code`, `scan_github_pr`, `check_repo_reputation`, `verify_before_install`, `pin_mcp_manifest` (Cryptographic MCP Rug-Pull Firewall), and `x402_paid_audit`.

## HTTP 402 (`x402` v2) Machine-Payable Base USDC Oracle

```bash
# 1. Trigger HTTP 402 Payment Required ($1.00 USDC on Base Mainnet eip155:8453)
curl -i -X POST https://sentinel.ouroboros-sentinel.workers.dev/x402/audit \
  -H "Content-Type: application/json" \
  -d '{"github_url":"https://github.com/Polymarket/agents/blob/main/agents/application/trade.py"}'

# 2. Retry with X-Payment-Tx: <0x_base_tx_hash> to receive the verified EIP-712 attestation
```

## Quick Start (Local Development & Tests)

```bash
# Run full unittest suite (47+ tests)
PYTHONPATH=src python -m unittest discover -s tests -v

# Audit a file or directory with SARIF 2.1.0 output
PYTHONPATH=src python -m ouroboros_sentinel --audit src --format sarif --output ouroboros.sarif

# Run CEO live ops monitor
python infra/scripts/monitor_ops.py
```
