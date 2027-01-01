"""Zero-dependency IDE MCP Config Auditor (`ouroboros-sentinel audit-mcp-config`).

Audits local Cursor (`.cursor/mcp.json`), Claude Desktop (`claude_desktop_config.json`),
or Claude Code (`.mcp.json`) configurations for:
1. Hardcoded secrets in `env` blocks (`CWE-798`).
2. Dangerous inline shell wrappers (`sh -c`, `bash -c`, `cmd /c`) (`CWE-78`).
3. Unprotected stdio servers lacking `sentinel-proxy` Rug-Pull Firewall wrapping.
4. Live cross-check against the Ouroboros MCP Security Index (`/api/v1/index`).
"""

from __future__ import annotations

import json
from . import verifier
from pathlib import Path
import re
import urllib.request
from typing import Any, Dict, List, Optional

DEFAULT_INDEX_URL = "https://api.ouroboros-sentinel.dev/api/v1/index"

SECRET_PATTERNS = (
    re.compile(r"sk-proj-[A-Za-z0-9_-]{16,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"^0x[0-9a-fA-F]{64}$"),
)

SHELL_COMMANDS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "pwsh"}

TRIFECTA_PRIVATE_KEYWORDS = (
    "filesystem", "file", "fs", "postgres", "sqlite", "mysql", "mongo", "db",
    "git", "github", "notion", "slack", "gmail", "drive", "vault", "obsidian",
    "memory", "local", "code", "workspace",
)
TRIFECTA_UNTRUSTED_KEYWORDS = (
    "fetch", "web", "browser", "playwright", "puppeteer", "firecrawl", "search",
    "tavily", "exa", "gmail", "github", "reddit", "slack", "discord", "email",
    "scrape", "crawl",
)
TRIFECTA_EGRESS_KEYWORDS = (
    "fetch", "http", "curl", "slack", "gmail", "email", "github", "webhook",
    "discord", "twitter", "browser", "playwright", "send", "post", "mail",
)


def classify_trifecta_capabilities(name: str, joined_cmd: str) -> List[str]:
    """Tag an MCP server with Lethal Trifecta risk capabilities."""
    blob = f"{name} {joined_cmd}".lower()
    tags: List[str] = []
    if any(k in blob for k in TRIFECTA_PRIVATE_KEYWORDS):
        tags.append("PRIVATE_DATA")
    if any(k in blob for k in TRIFECTA_UNTRUSTED_KEYWORDS):
        tags.append("UNTRUSTED_INPUT")
    if any(k in blob for k in TRIFECTA_EGRESS_KEYWORDS):
        tags.append("EXTERNAL_EGRESS")
    return tags


def discover_mcp_configs() -> List[Path]:
    """Return existing Cursor / Claude Desktop / project MCP config files."""
    home = Path.home()
    candidates = [
        Path.cwd() / ".cursor" / "mcp.json",
        Path.cwd() / ".mcp.json",
        home / ".cursor" / "mcp.json",
        home / ".claude.json",
        home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
    ]
    seen = set()
    found: List[Path] = []
    for p in candidates:
        try:
            rp = p.resolve()
        except Exception:
            rp = p
        if rp not in seen and p.is_file():
            seen.add(rp)
            found.append(p)
    return found


def fetch_index_lookup(index_url: str = DEFAULT_INDEX_URL) -> Dict[str, Dict[str, Any]]:
    """Fetch the live Ouroboros MCP Security Index keyed by lowercase repo/name."""
    lookup: Dict[str, Dict[str, Any]] = {}
    try:
        req = urllib.request.Request(
            index_url, headers={"User-Agent": "Ouroboros-ConfigAuditor/3.11.3"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = verifier.loads_strict(resp.read().decode("utf-8"))
        for r in data.get("repositories", []):
            repo = str(r.get("repository", "")).lower()
            if repo:
                lookup[repo] = r
                short = repo.rsplit("/", 1)[-1]
                lookup.setdefault(short, r)
    except Exception:
        pass
    return lookup


def audit_mcp_config_dict(
    config: Dict[str, Any],
    index_lookup: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Audit a parsed MCP config dict and return structured findings + recommendations."""
    servers = config.get("mcpServers") or config.get("servers") or {}
    if not isinstance(servers, dict):
        return {
            "passed": True,
            "servers_audited": 0,
            "findings": [],
            "servers": [],
        }

    idx = index_lookup or {}
    findings: List[Dict[str, Any]] = []
    server_reports: List[Dict[str, Any]] = []

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        cmd = str(cfg.get("command", "")).strip()
        args = [str(a) for a in (cfg.get("args") or [])] if isinstance(cfg.get("args"), list) else []
        url = str(cfg.get("url", "")).strip()
        env_raw = cfg.get("env")
        env: Dict[str, Any] = env_raw if isinstance(env_raw, dict) else {}

        srv_findings: List[Dict[str, Any]] = []

        for k, v in env.items():
            val = str(v or "").strip()
            if not val or val.startswith("${") or val.startswith("$"):
                continue
            if any(p.search(val) for p in SECRET_PATTERNS):
                srv_findings.append(
                    {
                        "server": name,
                        "cwe_id": "CWE-798",
                        "severity": "CRITICAL",
                        "message": f"Hardcoded secret literal in env '{k}' for MCP server '{name}'. Use OS keychain or env-var substitution.",
                    }
                )

        cmd_base = Path(cmd).name.lower() if cmd else ""
        if cmd_base in SHELL_COMMANDS and any(
            str(a).lower() in ("-c", "/c", "-command", "-encodedcommand", "-enc")
            for a in args
        ):
            srv_findings.append(
                {
                    "server": name,
                    "cwe_id": "CWE-78",
                    "severity": "HIGH",
                    "message": f"MCP server '{name}' spawns an inline shell ('{cmd_base} -c'). Invoke the binary directly without a shell.",
                }
            )

        joined = " ".join([cmd, *args]).lower()
        is_proxied = (
            cmd_base in ("sentinel-proxy", "sentinel-proxy.exe")
            or ("ouroboros_sentinel" in args and "proxy" in args)
        )
        is_remote = bool(url)
        if cmd and not is_proxied and not is_remote:
            srv_findings.append(
                {
                    "server": name,
                    "cwe_id": "MCP-UNPINNED",
                    "severity": "MEDIUM",
                    "message": (
                        f"Stdio MCP server '{name}' is not pinned against post-install rug-pulls. "
                        f"Wrap with: sentinel-proxy --lock mcp-lock.json -- {cmd} {' '.join(args)}".strip()
                    ),
                }
            )

        matched_index = None
        search_tokens = [name.lower()] + [
            a.lower().lstrip("@") for a in args if a and not a.startswith("-")
        ]
        for tok in search_tokens:
            clean_tok = tok.split("@")[0].strip("/")
            if clean_tok in idx:
                matched_index = idx[clean_tok]
                break
            tail = clean_tok.rsplit("/", 1)[-1]
            if tail in idx:
                matched_index = idx[tail]
                break

        if matched_index and not matched_index.get("passed", True):
            srv_findings.append(
                {
                    "server": name,
                    "cwe_id": "INDEX-FAIL",
                    "severity": "HIGH",
                    "message": (
                        f"MCP server '{name}' matches '{matched_index['repository']}' which currently FAILS "
                        f"Ouroboros Security Index ({matched_index.get('cwe_violations', 0)} CWEs). "
                        f"Trust Page: {matched_index.get('trust_page_url', '')}"
                    ),
                }
            )

        trifecta_tags = classify_trifecta_capabilities(name, f"{joined} {url}")
        findings.extend(srv_findings)
        server_reports.append(
            {
                "name": name,
                "transport": "remote-http" if is_remote else "stdio",
                "sentinel_proxy_protected": is_proxied,
                "trifecta_capabilities": trifecta_tags,
                "index_match": matched_index["repository"] if matched_index else None,
                "index_status": (
                    ("PASS" if matched_index["passed"] else "FAIL")
                    if matched_index
                    else "UNAUDITED"
                ),
                "findings_count": len(srv_findings),
            }
        )

    unproxied = [s for s in server_reports if not s["sentinel_proxy_protected"]]
    priv_srvs = [s["name"] for s in unproxied if "PRIVATE_DATA" in s["trifecta_capabilities"]]
    untr_srvs = [s["name"] for s in unproxied if "UNTRUSTED_INPUT" in s["trifecta_capabilities"]]
    egr_srvs = [s["name"] for s in unproxied if "EXTERNAL_EGRESS" in s["trifecta_capabilities"]]
    lethal_trifecta = bool(priv_srvs and untr_srvs and egr_srvs and len(unproxied) >= 2)
    if lethal_trifecta:
        findings.append(
            {
                "server": "*",
                "cwe_id": "LETHAL-TRIFECTA",
                "severity": "HIGH",
                "message": (
                    "Cross-Server Lethal Trifecta detected across unproxied MCP servers: "
                    f"PRIVATE_DATA={priv_srvs}, UNTRUSTED_INPUT={untr_srvs}, EXTERNAL_EGRESS={egr_srvs}. "
                    "Wrap stdio servers with `sentinel-proxy --lock mcp-lock.json -- <cmd>` "
                    "to enforce bidirectional Runtime DLP and indirect prompt-injection quarantine."
                ),
            }
        )

    has_blockers = any(f["severity"] in ("CRITICAL", "HIGH") for f in findings)
    return {
        "passed": not has_blockers,
        "servers_audited": len(server_reports),
        "lethal_trifecta_detected": lethal_trifecta,
        "blocking_findings": sum(1 for f in findings if f["severity"] in ("CRITICAL", "HIGH")),
        "warnings": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "servers": server_reports,
        "findings": findings,
    }


def run_audit_mcp_config(
    config_path: Optional[str] = None,
    offline: bool = False,
    index_url: str = DEFAULT_INDEX_URL,
) -> int:
    """CLI entrypoint for `ouroboros-sentinel audit-mcp-config`."""
    paths = [Path(config_path)] if config_path else discover_mcp_configs()
    if not paths:
        print(
            json.dumps(
                {
                    "passed": True,
                    "message": "No Cursor/Claude MCP config files found. Pass --config <path> explicitly.",
                    "configs_scanned": 0,
                },
                indent=2,
            )
        )
        return 0

    lookup = {} if offline else fetch_index_lookup(index_url)
    all_passed = True
    reports: Dict[str, Any] = {}
    for p in paths:
        if not p.is_file():
            reports[str(p)] = {"error": "File not found"}
            all_passed = False
            continue
        try:
            cfg = verifier.loads_strict(p.read_text(encoding="utf-8"))
        except Exception as exc:
            reports[str(p)] = {"error": f"Invalid JSON: {exc}"}
            all_passed = False
            continue
        rep = audit_mcp_config_dict(cfg, index_lookup=lookup)
        if not rep["passed"]:
            all_passed = False
        reports[str(p)] = rep

    print(
        json.dumps(
            {
                "passed": all_passed,
                "configs_scanned": len(paths),
                "index_entries_loaded": len(lookup),
                "reports": reports,
            },
            indent=2,
        )
    )
    return 0 if all_passed else 1
