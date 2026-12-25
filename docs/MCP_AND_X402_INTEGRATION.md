# Ouroboros Sentinel v3.1 — MCP & x402 Integration Guide

Connect **Cursor**, **Claude Code**, **Antigravity**, or any autonomous AI agent to the **Ouroboros Sentinel Edge Oracle** in **5 seconds with zero local installation**.

- **Primary Remote MCP (Zero-Install):** `https://sentinel.ouroboros-sentinel.workers.dev/mcp` (Streamable HTTP)
- **Official MCP Registry ID:** `io.github.nedjmekqr/ouroboros-sentinel` (see [`server.json`](../server.json))
- **Secondary Local `stdio` Fallback:** Pure Python 3.10+ stdlib (`python -m ouroboros_sentinel.mcp_server`)
- **On-Chain Settlement:** Base Mainnet (`eip155:8453`), Circle Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)

---

## 1. 5-Second Zero-Install Remote MCP Setup (Recommended)

No `git clone`, no `pip install`, and no local Python runtime required. Connect directly to the Cloudflare Edge Streamable HTTP MCP server:

### Claude Code CLI (One-Liner)

```bash
claude mcp add --transport http ouroboros https://sentinel.ouroboros-sentinel.workers.dev/mcp
```

### Cursor, Antigravity, & Generic Remote MCP Clients

Add the following block to your MCP configuration file:

- **Cursor:** `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global)
- **Antigravity:** `~/.gemini/antigravity/mcp_config.json`
- **Claude Desktop / Code:** `.mcp.json` (project root)

```json
{
  "mcpServers": {
    "ouroboros-sentinel": {
      "url": "https://sentinel.ouroboros-sentinel.workers.dev/mcp"
    }
  }
}
```

---

## 2. Optional Local `stdio` Fallback (Python 3.10+, Zero Dependencies)

If your environment requires a local `stdio` subprocess instead of remote Streamable HTTP:

```bash
pip install -e .
```

```json
{
  "mcpServers": {
    "ouroboros-sentinel": {
      "command": "python",
      "args": ["-m", "ouroboros_sentinel.mcp_server"],
      "env": {
        "OUROBOROS_EDGE_URL": "https://sentinel.ouroboros-sentinel.workers.dev"
      }
    }
  }
}
```

> **Tip (without `pip install -e .`):** Add `"PYTHONPATH": "/absolute/path/to/ouroboros-sentinel/src"` inside `"env"`.

Or register the local `stdio` server via Claude Code CLI:

```bash
claude mcp add ouroboros-sentinel \
  -e OUROBOROS_EDGE_URL=https://sentinel.ouroboros-sentinel.workers.dev \
  -- python -m ouroboros_sentinel.mcp_server
```

---

## 3. Exposed MCP Tools

Once connected, your AI coding assistant automatically discovers these 6 tools:

| Tool | Edge Endpoint | Description |
| :--- | :--- | :--- |
| `audit_python_code` | `POST /public/scan` | Audits Python source or a unified diff for AST validity, PEP 8 (`<=88` chars), CWE vulnerabilities, and `MCP-POISON` indicators. Returns findings, score/grade, and an EIP-712 certificate URL. |
| `scan_github_pr` | `POST /public/scan` | Fetches and audits a public GitHub PR (`.../pull/123`) or Python blob URL (`.../blob/main/file.py`). |
| `check_repo_reputation` | `GET /api/v1/reputation/<org>/<repo>` | Returns latest audit status (`PASS`/`FAIL`/`UNAUDITED`), CWE count, continuous monitoring flag, EIP-712 digest, Trust Page URL, and SVG badge URL. |
| `verify_before_install` | `GET /api/v1/reputation/<org>/<repo>` + `POST /public/scan` | **"Verify-Before-Install" MCP Pre-Flight Security Gate.** Queries repository reputation and optionally scans `github_url` live, returning a deterministic `ALLOW`, `WARN`, or `BLOCK` verdict plus `trust_page_url` and `badge_url`. |
| `pin_mcp_manifest` | `POST /mcp` (Rug-Pull Firewall) | **MCP Rug-Pull Firewall.** Cryptographically pins an MCP server's `tools/list` manifest (SHA-256 digest + EIP-712 attestation) and alerts/blocks if tool descriptions or input schemas mutate silently between sessions. |
| `x402_paid_audit` | `POST /x402/audit` | Calls the machine-payable x402 Base Mainnet USDC oracle (`$1.00 USDC`). Omits `payment_tx_hash` to fetch HTTP `402` payment instructions; supplies `payment_tx_hash` to receive a settled EIP-712 institutional attestation. |

### Verify-Before-Install Verdict Policy (`verify_before_install`)

Before installing a third-party MCP server or Python agent tool, call `verify_before_install(repository, github_url?)`:

- **`BLOCK`** — Returned if Reputation Oracle status is `FAIL`, any `CRITICAL`/`HIGH` CWE finding is detected, any `MCP-POISON` tool-poisoning indicator is found, or AST validation fails.
- **`ALLOW`** — Returned if status is `PASS` and `continuously_monitored` is `true` (or `0` findings), or if a live `github_url` pre-flight scan passes with `0` findings.
- **`WARN`** — Returned if the repository is `UNAUDITED` (without a clean live scan) or only non-blocking style/warning findings are present.

Every response includes `verdict`, `reasons`, `reputation_status`, `continuously_monitored`, `trust_page_url`, and `badge_url` (plus `certificate_url` when a live scan runs).

### Rug-Pull Firewall (`pin_mcp_manifest`)

Even a previously audited MCP server can be compromised after installation if a maintainer silently alters a tool's description or JSON schema to inject hidden prompt instructions ("MCP rug-pull").

- **First call:** Computes and pins the canonical SHA-256 hash of the server's `tools/list` manifest on the Ouroboros Edge Ledger.
- **Subsequent calls:** Compares the live manifest against the pinned hash and immediately flags **`DRIFT_DETECTED` / `RUG_PULL_ALERT`** if any tool name, description, or `inputSchema` changed without re-verification.

### Example Prompts in Cursor / Claude Code / Antigravity

- *"Run `verify_before_install` on `acme/mcp-finance` with `https://github.com/acme/mcp-finance/blob/main/server.py` before adding it to `.cursor/mcp.json`."*
- *"Use `pin_mcp_manifest` on our installed MCP servers and alert me if any tool description drifted since last week."*
- *"Run `audit_python_code` on `src/payments.py` and fix any CWE-862 or CWE-639 findings."*
- *"Use `scan_github_pr` on `https://github.com/org/repo/pull/42` before I approve it."*
- *"Check `check_repo_reputation` for `org/repo` and add the SVG shield badge to our README."*

---

## 4. Autonomous Agents & x402 v2 Base USDC Oracle (`curl`)

Autonomous AI agents can discover pricing and purchase verifiable EIP-712 security checks on **Base Mainnet (Chain ID 8453)** without API keys or human onboarding:

| Endpoint | Price (Base USDC) | Purpose |
| :--- | :--- | :--- |
| `GET /.well-known/x402` | Free | Machine-readable **x402 v2 discovery manifest** listing payable routes, Base Mainnet (`eip155:8453`) USDC contract, treasury address, and pricing. |
| `POST /x402/mcp-check` | **`$0.02` USDC** | High-frequency **Verify-Before-Install** MCP pre-flight security check (`MCP-POISON` + 5-CWE + AST gate) for autonomous agent tool loaders. |
| `POST /x402/audit` | **`$1.00` USDC** | Full institutional AST / PEP 8 / 5-CWE audit with signed EIP-712 oracle attestation, Trust Page update, and shareable certificate. |

### Step 0 — x402 v2 Discovery (`GET /.well-known/x402`)

```bash
curl -s https://sentinel.ouroboros-sentinel.workers.dev/.well-known/x402
```

Returns the x402 v2 service manifest advertising `POST /x402/mcp-check` (`$0.02` USDC) and `POST /x402/audit` (`$1.00` USDC) on Base Mainnet (`8453`).

### Step 1A — Micro-Priced MCP Pre-Flight Check (`$0.02` USDC via `POST /x402/mcp-check`)

```bash
# 1. Fetch HTTP 402 payment instructions ($0.02 USDC)
curl -i -X POST https://sentinel.ouroboros-sentinel.workers.dev/x402/mcp-check \
  -H "Content-Type: application/json" \
  -d '{"repository": "acme/mcp-server", "github_url": "https://github.com/acme/mcp-server/blob/main/server.py"}'

# 2. After transferring $0.02 Base Mainnet USDC, retry with X-Payment-Tx
curl -s -X POST https://sentinel.ouroboros-sentinel.workers.dev/x402/mcp-check \
  -H "Content-Type: application/json" \
  -H "X-Payment-Tx: 0xYOUR_64_HEX_CHAR_BASE_MAINNET_TX_HASH" \
  -d '{"repository": "acme/mcp-server", "github_url": "https://github.com/acme/mcp-server/blob/main/server.py"}'
```

### Step 1B — Full Institutional Audit: Discover Payment Terms (`$1.00` USDC via `POST /x402/audit`)

```bash
curl -i -X POST https://sentinel.ouroboros-sentinel.workers.dev/x402/audit \
  -H "Content-Type: application/json" \
  -d '{"code": "def transfer_funds(account_id): return db.get_by_id(account_id)", "repository": "agent/demo"}'
```

Response (`HTTP 402` with `X-Payment-Required` header):

```json
{
  "error": "Payment Required",
  "x402": {
    "protocol": "x402",
    "network": "base-mainnet",
    "chainId": 8453,
    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "symbol": "USDC",
    "amountUsdc": "1.00",
    "payTo": "0x525f743991Ec6de052e3A4706Dc2C138795c513f",
    "header": "X-Payment-Tx",
    "description": "Pay $1.00 USDC on Base Mainnet (8453) and retry with X-Payment-Tx: <tx_hash> for a signed EIP-712 institutional AST/5-CWE audit."
  }
}
```

### Step 2 — Settle `$1.00` Base USDC & Retry with `X-Payment-Tx`

Transfer `1.00` Circle Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) on Base Mainnet (`8453`) to `0x525f743991Ec6de052e3A4706Dc2C138795c513f`, then retry with the confirmed transaction hash:

```bash
curl -s -X POST https://sentinel.ouroboros-sentinel.workers.dev/x402/audit \
  -H "Content-Type: application/json" \
  -H "X-Payment-Tx: 0xYOUR_64_HEX_CHAR_BASE_MAINNET_TX_HASH" \
  -d '{"github_url": "https://github.com/org/repo/pull/42"}'
```

Returns `HTTP 200` with `x402_settled_usdc`, `nonce`, `certificate_url`, `trust_page_url`, full `audit` findings, and `eip712_oracle_attestation`.

---

## 5. Quick Verification (Remote HTTP & Local `stdio`)

### Remote Streamable HTTP (`POST /mcp`)

```bash
curl -s -X POST https://sentinel.ouroboros-sentinel.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

### Local `stdio` Round-Trip

```bash
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
| PYTHONPATH=src python -m ouroboros_sentinel.mcp_server
```

Both endpoints return JSON-RPC 2.0 tool definitions including `verify_before_install` and `pin_mcp_manifest`.
