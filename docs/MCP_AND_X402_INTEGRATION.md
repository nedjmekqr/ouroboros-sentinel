# Ouroboros Sentinel v2.2 — MCP & x402 Integration Guide

Connect **Cursor**, **Claude Code**, **Antigravity**, or any autonomous AI agent to the **Ouroboros Sentinel Edge Oracle** in under 1 minute.

- **Zero dependencies** — pure Python 3.10+ standard library JSON-RPC 2.0 over `stdio`.
- **Live Edge Oracle:** `https://sentinel.ouroboros-sentinel.workers.dev` (override via `OUROBOROS_EDGE_URL`).
- **On-Chain Settlement:** Base Mainnet (Chain ID `8453`), Circle Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`).

---

## 1. Prerequisites (10 Seconds)

Install the package in editable mode (or ensure `PYTHONPATH=src` points to your checkout):

```bash
pip install -e .
```

Verify the MCP server starts cleanly:

```bash
python -m ouroboros_sentinel.mcp_server
```

*(Press `Ctrl+C` to exit; the server communicates via newline-delimited JSON-RPC 2.0 on `stdin`/`stdout`.)*

---

## 2. IDE & Agent Setup (1-Minute Config)

### Standard `mcpServers` JSON (Cursor, Antigravity, & Generic MCP Clients)

Add the following block to your MCP configuration file:

- **Cursor:** `.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global)
- **Antigravity:** `~/.gemini/antigravity/mcp_config.json`
- **Claude Desktop / Code:** `.mcp.json` (project root)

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

### Claude Code CLI (One-Liner)

```bash
claude mcp add ouroboros-sentinel \
  -e OUROBOROS_EDGE_URL=https://sentinel.ouroboros-sentinel.workers.dev \
  -- python -m ouroboros_sentinel.mcp_server
```

---

## 3. Exposed MCP Tools

Once connected, your AI coding assistant automatically discovers these 4 tools:

| Tool | Edge Endpoint | Description |
| :--- | :--- | :--- |
| `audit_python_code` | `POST /public/scan` | Audits Python source or a unified diff for AST validity, PEP 8 (`<=88` chars), and 5 CWE classes (`CWE-94`, `CWE-78`, `CWE-502`, `CWE-862`, `CWE-639`). Returns findings, score/grade, and an EIP-712 certificate URL. |
| `scan_github_pr` | `POST /public/scan` | Fetches and audits a public GitHub PR (`.../pull/123`) or Python blob URL (`.../blob/main/file.py`). |
| `check_repo_reputation` | `GET /api/v1/reputation/<org>/<repo>` | Returns latest audit status (`PASS`/`FAIL`/`UNAUDITED`), CWE count, continuous monitoring flag, EIP-712 digest, Trust Page URL, and SVG badge URL. |
| `x402_paid_audit` | `POST /x402/audit` | Calls the machine-payable x402 Base Mainnet USDC oracle (`$1.00 USDC`). Omits `payment_tx_hash` to fetch HTTP `402` payment instructions; supplies `payment_tx_hash` to receive a settled EIP-712 institutional attestation. |

### Example Prompts in Cursor / Claude Code / Antigravity

- *"Run `audit_python_code` on `src/payments.py` and fix any CWE-862 or CWE-639 findings."*
- *"Use `scan_github_pr` on `https://github.com/org/repo/pull/42` before I approve it."*
- *"Check `check_repo_reputation` for `org/repo` and add the SVG shield badge to our README."*

---

## 4. Autonomous Agents & x402 Base USDC Oracle (`curl`)

Autonomous AI agents can purchase verifiable EIP-712 security audits on demand for **$1.00 USDC** on **Base Mainnet (Chain ID 8453)** without API keys or human onboarding.

### Step 1 — Discover Payment Terms (HTTP `402 Payment Required`)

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

## 5. Quick Local Verification (JSON-RPC Round-Trip)

```bash
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
| PYTHONPATH=src python -m ouroboros_sentinel.mcp_server
```

You should see two JSON-RPC 2.0 responses: the `initialize` server capabilities and the 4 registered Ouroboros Sentinel tools.
