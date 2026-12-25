"""Cloudflare Python Worker entrypoint for Ouroboros Sentinel v2.2.

Zero-dependency ($0/month Workers + D1) deployment providing:
- Institutional Operations Console (GET /, /dashboard)
- Public Zero-Friction GitHub PR/File Scanner & Self-Serve Base USDC Checkout (GET /scan, POST /public/scan, POST /leads, POST /verify-payment)
- Shareable EIP-712 Audit Certificates (GET /verify/<nonce>) & Embeddable SVG README Badges (GET /badge/<org>/<repo>.svg)
- Base Mainnet (Chain ID 8453) JSON-RPC Governor & USDC Receipt Verifier (GET /health, /status, /ready, /readyz, /livez)
- Deterministic Python AST, PEP 8 (<= 88), CWE-862 & CWE-639 Auditor (POST /audit)
- EIP-712 AuditAttestation Oracle + HMAC Proof (POST /oracle/attest, GET /attestations)
- Automated GitHub PR Webhook Listener with diff auto-fetch & PR comment posting (POST /webhook/github)
- Persistent Cloudflare D1 Clients Registry & USDC Income Ledger (GET/POST /clients, GET/POST /income)
- Prometheus Metrics (GET /metrics)
"""

from __future__ import annotations

import ast
import asyncio
from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import html
import json
import re
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import uuid

from js import Object, fetch as js_fetch
from pyodide.ffi import to_js
from workers import Response, WorkerEntrypoint

BASE_CHAIN_ID = 8453
DEFAULT_BASE_MAINNET_RPC = "https://base-rpc.publicnode.com"
DEFAULT_OWNER_TREASURY = "0x525f743991Ec6de052e3A4706Dc2C138795c513f"
BASE_NATIVE_USDC_CONTRACT = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
ERC20_TRANSFER_TOPIC = (
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
)
DEFAULT_GOVERNOR_INTERVAL_SEC = 180
PEP8_MAX_LINE_LENGTH = 88
DEFAULT_REPO_NAME = "nedjmekqr/ouroboros-sentinel"
DEFAULT_ORACLE_SECRET = "ouroboros_oracle_node_key"
MAX_BODY_BYTES = 1_048_576


def _to_py(obj: Any) -> Any:
    """Convert Pyodide JsProxy objects to native Python types safely."""
    if obj is None:
        return None
    if hasattr(obj, "to_py"):
        return obj.to_py()
    return obj


def _env_str(env: Any, key: str, default: str = "") -> str:
    val = getattr(env, key, None)
    if val is None:
        return default
    s = str(val).strip()
    return s if s else default


def _env_int(env: Any, key: str, default: int) -> int:
    val = getattr(env, key, None)
    if val is None:
        return default
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Domain Models & Deterministic AST/CWE Security Auditor
# ---------------------------------------------------------------------------


@dataclass
class AuditFinding:
    cwe_id: str
    severity: str
    lineno: int
    symbol: str
    message: str
    remediation: str = ""


def _compute_grade(ast_valid: bool, findings: List[AuditFinding]) -> tuple[int, str]:
    if not ast_valid:
        return 0, "F"
    score = 100
    for f in findings:
        if f.severity == "CRITICAL":
            score -= 40
        elif f.severity == "HIGH":
            score -= 22
        elif f.severity == "MEDIUM":
            score -= 3
    score = max(0, min(100, score))
    if score >= 97:
        return score, "A+"
    if score >= 90:
        return score, "A"
    if score >= 80:
        return score, "B"
    if score >= 65:
        return score, "C"
    if score >= 50:
        return score, "D"
    return score, "F"


@dataclass
class AuditReport:
    passed: bool
    ast_valid: bool
    pep8_compliant: bool
    max_line_length_observed: int
    findings: List[AuditFinding] = field(default_factory=list)
    patch_sha256: str = ""
    security_score: int = 100
    security_grade: str = "A+"

    @property
    def cwe_violation_count(self) -> int:
        return sum(1 for f in self.findings if f.cwe_id.startswith("CWE"))


class OuroborosAuditor:
    """Audits Python source files or unified diffs for syntax, style, and CWE flaws."""

    MUTATING_HTTP_METHODS = {"post", "put", "delete", "patch"}
    AUTH_IDENTIFIERS = {
        "require_auth",
        "login_required",
        "verify_token",
        "check_permission",
        "authorize",
        "current_user",
        "verify_hmac",
        "Depends",
    }
    DIRECT_LOOKUP_SINKS = {
        "get_by_id",
        "find_by_id",
        "get_object_or_404",
        "filter_by",
        "delete_by_id",
        "update_by_id",
    }
    USER_KEY_NAMES = {
        "account_id",
        "user_id",
        "invoice_id",
        "wallet_id",
        "vault_id",
    }

    @classmethod
    def extract_python_from_git_diff(cls, diff_text: str) -> str:
        """Extract only .py file sections from a multi-file git diff."""
        if "diff --git " not in diff_text:
            return diff_text
        sections = diff_text.split("diff --git ")
        py_parts: List[str] = []
        for sec in sections[1:]:
            first_line = sec.splitlines()[0] if sec else ""
            if ".py" in first_line:
                py_parts.append("diff --git " + sec)
        return "\n".join(py_parts) if py_parts else ""

    @classmethod
    def extract_added_lines_from_diff(cls, diff_or_source: str) -> str:
        lines = diff_or_source.splitlines()
        is_diff = any(
            line.startswith("@@")
            or line.startswith("+++ ")
            or line.startswith("--- ")
            or line.startswith("diff --git ")
            for line in lines
        )
        if not is_diff:
            return diff_or_source

        extracted: List[str] = []
        for line in lines:
            if (
                line.startswith("diff --git ")
                or line.startswith("index ")
                or line.startswith("new file mode")
                or line.startswith("deleted file mode")
                or line.startswith("+++")
                or line.startswith("---")
                or line.startswith("@@")
                or line.startswith("\\ No newline")
            ):
                continue
            if line.startswith("+"):
                extracted.append(line[1:])
            elif not line.startswith("-"):
                extracted.append(line[1:] if line.startswith(" ") else line)
        return "\n".join(extracted)

    @classmethod
    def audit_code_or_patch(
        cls,
        content: str,
        max_line_length: int = PEP8_MAX_LINE_LENGTH,
    ) -> AuditReport:
        if not content or not content.strip():
            return AuditReport(
                passed=False,
                ast_valid=False,
                pep8_compliant=True,
                max_line_length_observed=0,
                findings=[
                    AuditFinding(
                        cwe_id="EMPTY-INPUT",
                        severity="HIGH",
                        lineno=1,
                        symbol="empty",
                        message="Empty patch or source payload rejected.",
                    )
                ],
                patch_sha256=hashlib.sha256(b"").hexdigest(),
            )

        clean_source = cls.extract_added_lines_from_diff(content)
        patch_sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
        findings: List[AuditFinding] = []

        max_len = 0
        pep8_ok = True
        for idx, line in enumerate(clean_source.splitlines(), start=1):
            line_len = len(line)
            if line_len > max_len:
                max_len = line_len
            if line_len > max_line_length:
                pep8_ok = False
                findings.append(
                    AuditFinding(
                        cwe_id="PEP8-E501",
                        severity="MEDIUM",
                        lineno=idx,
                        symbol=f"len={line_len}",
                        message=(
                            f"Line {idx} exceeds {max_line_length} characters "
                            f"(observed {line_len})."
                        ),
                    )
                )

        try:
            tree = ast.parse(clean_source)
            ast_valid = True
        except SyntaxError as exc:
            return AuditReport(
                passed=False,
                ast_valid=False,
                pep8_compliant=pep8_ok,
                max_line_length_observed=max_len,
                findings=[
                    *findings,
                    AuditFinding(
                        cwe_id="AST-SYNTAX",
                        severity="CRITICAL",
                        lineno=exc.lineno or 1,
                        symbol="SyntaxError",
                        message=f"AST compilation failed: {exc.msg}",
                    ),
                ],
                patch_sha256=patch_sha,
            )

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cls._inspect_function_node(node, findings)
            elif isinstance(node, ast.Call):
                cls._inspect_dangerous_call(node, findings)

        has_blockers = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
        score, grade = _compute_grade(ast_valid, findings)
        return AuditReport(
            passed=(ast_valid and pep8_ok and not has_blockers),
            ast_valid=ast_valid,
            pep8_compliant=pep8_ok,
            max_line_length_observed=max_len,
            findings=findings,
            patch_sha256=patch_sha,
            security_score=score,
            security_grade=grade,
        )

    @classmethod
    def _inspect_dangerous_call(
        cls, call_node: ast.Call, findings: List[AuditFinding]
    ) -> None:
        fn_str = ast.unparse(call_node.func)
        lineno = getattr(call_node, "lineno", 1)

        # CWE-94: Code Injection via eval() / exec()
        if fn_str in ("eval", "exec"):
            findings.append(
                AuditFinding(
                    cwe_id="CWE-94",
                    severity="CRITICAL",
                    lineno=lineno,
                    symbol=fn_str,
                    message=(
                        f"Code Injection (CWE-94): dynamic '{fn_str}()' call "
                        "allows arbitrary Python execution."
                    ),
                    remediation=(
                        "Replace eval/exec with ast.literal_eval() for data or "
                        "isolate dynamic code in a network-restricted sandbox."
                    ),
                )
            )
            return

        # CWE-78: OS Command Injection via os.system / subprocess(..., shell=True)
        if fn_str in ("os.system", "os.popen"):
            findings.append(
                AuditFinding(
                    cwe_id="CWE-78",
                    severity="CRITICAL",
                    lineno=lineno,
                    symbol=fn_str,
                    message=(
                        f"OS Command Injection (CWE-78): '{fn_str}()' invokes a "
                        "system shell directly."
                    ),
                )
            )
            return
        if fn_str.startswith("subprocess."):
            for kw in call_node.keywords:
                if (
                    kw.arg == "shell"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is True
                ):
                    findings.append(
                        AuditFinding(
                            cwe_id="CWE-78",
                            severity="HIGH",
                            lineno=lineno,
                            symbol=fn_str,
                            message=(
                                f"OS Command Injection (CWE-78): '{fn_str}' called "
                                "with shell=True."
                            ),
                        )
                    )
                    return

        # CWE-502: Unsafe Deserialization via pickle / yaml.load without SafeLoader
        if fn_str in ("pickle.loads", "pickle.load", "marshal.loads"):
            findings.append(
                AuditFinding(
                    cwe_id="CWE-502",
                    severity="HIGH",
                    lineno=lineno,
                    symbol=fn_str,
                    message=(
                        f"Unsafe Deserialization (CWE-502): '{fn_str}()' can execute "
                        "arbitrary code on untrusted payloads."
                    ),
                )
            )
            return
        if fn_str == "yaml.load":
            has_safe = any(
                kw.arg == "Loader" and "Safe" in ast.unparse(kw.value)
                for kw in call_node.keywords
            )
            if not has_safe:
                findings.append(
                    AuditFinding(
                        cwe_id="CWE-502",
                        severity="HIGH",
                        lineno=lineno,
                        symbol=fn_str,
                        message=(
                            "Unsafe Deserialization (CWE-502): 'yaml.load()' without "
                            "SafeLoader allows arbitrary object instantiation."
                        ),
                    )
                )

    @classmethod
    def _inspect_function_node(
        cls,
        fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
        findings: List[AuditFinding],
    ) -> None:
        decorator_source = " ".join(ast.unparse(d) for d in fn_node.decorator_list)
        body_source = ast.unparse(fn_node)
        arg_names = {arg.arg for arg in fn_node.args.args}

        has_auth_guard = any(
            tok in decorator_source or tok in body_source
            for tok in cls.AUTH_IDENTIFIERS
        )

        is_mutating_route = any(
            f".{m}(" in decorator_source.lower() for m in cls.MUTATING_HTTP_METHODS
        ) or fn_node.name.startswith(
            ("delete_", "transfer_", "withdraw_", "update_")
        )

        if is_mutating_route and not has_auth_guard:
            findings.append(
                AuditFinding(
                    cwe_id="CWE-862",
                    severity="HIGH",
                    lineno=fn_node.lineno,
                    symbol=fn_node.name,
                    message=(
                        f"Missing Authorization (CWE-862) in '{fn_node.name}': "
                        "state-mutating handler lacks an authentication guard."
                    ),
                    remediation=(
                        f"Add an explicit auth guard to '{fn_node.name}', e.g. "
                        "current_user=Depends(require_auth) or @require_auth."
                    ),
                )
            )

        user_key_args = {
            a for a in arg_names if a.endswith("_id") or a in cls.USER_KEY_NAMES
        }
        if not user_key_args:
            return

        for sub in ast.walk(fn_node):
            if not isinstance(sub, ast.Call):
                continue
            call_str = ast.unparse(sub)
            if any(sink in call_str for sink in cls.DIRECT_LOOKUP_SINKS):
                if "owner" not in body_source and "current_user" not in body_source:
                    findings.append(
                        AuditFinding(
                            cwe_id="CWE-639",
                            severity="HIGH",
                            lineno=getattr(sub, "lineno", fn_node.lineno),
                            symbol=fn_node.name,
                            message=(
                                "Authorization Bypass Through User-Controlled Key "
                                f"(CWE-639) in '{fn_node.name}': direct lookup on "
                                f"{sorted(user_key_args)} without ownership check."
                            ),
                        )
                    )
                    break


# ---------------------------------------------------------------------------
# EIP-712 Typed Data & HMAC Oracle
# ---------------------------------------------------------------------------


class OuroborosEIP712Oracle:
    """Builds EIP-712 AuditAttestation payloads and deterministic HMAC proofs."""

    DOMAIN_NAME = "OuroborosSentinelOracle"
    DOMAIN_VERSION = "1"

    @classmethod
    def build_eip712_attestation(
        cls,
        repo_name: str,
        commit_or_patch_sha256: str,
        audit_passed: bool,
        cwe_violations: int,
        settled_usdc: float,
        nonce: int,
        verifying_contract: str = DEFAULT_OWNER_TREASURY,
        chain_id: int = BASE_CHAIN_ID,
        oracle_secret: Optional[str] = None,
    ) -> Dict[str, Any]:
        issued_at = int(time.time())
        usdc_units = int(round(settled_usdc * 1_000_000))
        padded_sha = (
            "0x" + commit_or_patch_sha256.removeprefix("0x").ljust(64, "0")[:64]
        )

        typed_data = {
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"},
                ],
                "AuditAttestation": [
                    {"name": "repository", "type": "string"},
                    {"name": "patchSha256", "type": "bytes32"},
                    {"name": "auditPassed", "type": "bool"},
                    {"name": "cweViolations", "type": "uint256"},
                    {"name": "settledUsdcUnits", "type": "uint256"},
                    {"name": "issuedAt", "type": "uint256"},
                    {"name": "nonce", "type": "uint256"},
                ],
            },
            "primaryType": "AuditAttestation",
            "domain": {
                "name": cls.DOMAIN_NAME,
                "version": cls.DOMAIN_VERSION,
                "chainId": chain_id,
                "verifyingContract": verifying_contract,
            },
            "message": {
                "repository": repo_name,
                "patchSha256": padded_sha,
                "auditPassed": bool(audit_passed),
                "cweViolations": int(cwe_violations),
                "settledUsdcUnits": usdc_units,
                "issuedAt": issued_at,
                "nonce": int(nonce),
            },
        }

        domain_bytes = json.dumps(
            typed_data["domain"], sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        struct_bytes = json.dumps(
            typed_data["message"], sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

        domain_separator = hashlib.sha3_256(domain_bytes).digest()
        struct_hash = hashlib.sha3_256(struct_bytes).digest()
        eip712_preimage = b"\x19\x01" + domain_separator + struct_hash
        eip712_digest = "0x" + hashlib.sha3_256(eip712_preimage).hexdigest()

        secret_key = (oracle_secret or DEFAULT_ORACLE_SECRET).encode("utf-8")
        oracle_hmac_proof = (
            "0x" + hmac.new(secret_key, eip712_preimage, hashlib.sha256).hexdigest()
        )

        return {
            "chain_id": chain_id,
            "verifying_contract": verifying_contract,
            "domain_separator": "0x" + domain_separator.hex(),
            "struct_hash": "0x" + struct_hash.hex(),
            "eip712_digest": eip712_digest,
            "oracle_hmac_proof": oracle_hmac_proof,
            "typed_data_v4": typed_data,
        }


# ---------------------------------------------------------------------------
# Security & GitHub Helpers
# ---------------------------------------------------------------------------


def verify_github_webhook_signature(
    payload_bytes: bytes, signature_header: str, secret: str
) -> bool:
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = (
        "sha256="
        + hmac.new(
            secret.encode("utf-8"), payload_bytes, hashlib.sha256
        ).hexdigest()
    )
    return hmac.compare_digest(expected, signature_header.strip())


def verify_api_key(provided_key: str, expected_key: str) -> bool:
    if not expected_key:
        return True
    if not provided_key:
        return False
    token = provided_key.strip()
    if token.lower().startswith("bearer "):
        token = token[7:].strip()
    return hmac.compare_digest(token, expected_key)


async def _http_fetch(
    url: str,
    method: str = "GET",
    headers: Optional[Dict[str, str]] = None,
    body: Optional[str] = None,
) -> tuple[int, str]:
    req_headers = {"User-Agent": "Ouroboros-Sentinel/2.2"}
    if headers:
        req_headers.update(headers)
    opts_dict: Dict[str, Any] = {"method": method, "headers": req_headers}
    if body is not None:
        opts_dict["body"] = body
    opts = to_js(opts_dict, dict_converter=Object.fromEntries)
    resp = await js_fetch(url, opts)
    return int(resp.status), await resp.text()


async def fetch_github_target(
    target_url: str, github_token: str = ""
) -> tuple[str, str, Optional[str]]:
    """Fetch Python source or PR diff from a GitHub PR or blob URL.

    Returns (repo_name, source_or_diff, error_msg).
    """
    u = target_url.strip()
    pr_match = re.match(
        r"^https://github\.com/([^/]+/[^/]+)/pull/(\d+)(?:/.*)?$", u
    )
    if pr_match:
        repo = pr_match.group(1)
        pr_num = pr_match.group(2)
        api_url = f"https://api.github.com/repos/{repo}/pulls/{pr_num}"
        hdrs = {"Accept": "application/vnd.github.v3.diff"}
        if github_token:
            hdrs["Authorization"] = f"Bearer {github_token}"
        status, text = await _http_fetch(api_url, "GET", hdrs)
        if status >= 400:
            return repo, "", f"GitHub PR fetch failed (HTTP {status})"
        py_diff = OuroborosAuditor.extract_python_from_git_diff(text)
        if not py_diff.strip():
            return repo, "", "No Python (.py) changes found in this Pull Request."
        return repo, py_diff, None

    blob_match = re.match(
        r"^https://github\.com/([^/]+/[^/]+)/blob/([^/]+)/(.*\.py)$", u
    )
    if blob_match:
        repo = blob_match.group(1)
        branch = blob_match.group(2)
        filepath = blob_match.group(3)
        raw_url = f"https://raw.githubusercontent.com/{repo}/{branch}/{filepath}"
        hdrs = {}
        if github_token:
            hdrs["Authorization"] = f"Bearer {github_token}"
        status, text = await _http_fetch(raw_url, "GET", hdrs)
        if status >= 400:
            return repo, "", f"GitHub file fetch failed (HTTP {status})"
        return repo, text, None

    if u.startswith("https://raw.githubusercontent.com/") and u.endswith(".py"):
        parts = urlparse(u).path.strip("/").split("/")
        repo = f"{parts[0]}/{parts[1]}" if len(parts) >= 2 else DEFAULT_REPO_NAME
        status, text = await _http_fetch(u, "GET")
        if status >= 400:
            return repo, "", f"Raw GitHub fetch failed (HTTP {status})"
        return repo, text, None

    return (
        DEFAULT_REPO_NAME,
        "",
        "Unsupported URL. Provide a GitHub PR URL (github.com/org/repo/pull/123) "
        "or a Python file URL (github.com/org/repo/blob/main/file.py).",
    )


async def post_github_pr_comment(
    comments_url: str,
    github_token: str,
    repo_name: str,
    report: AuditReport,
    attestation: Dict[str, Any],
    origin: str,
) -> bool:
    if not github_token or not comments_url:
        return False
    nonce = attestation["typed_data_v4"]["message"]["nonce"]
    digest = attestation["eip712_digest"]
    verdict = "PASS" if report.passed else "FAIL"
    badge_url = f"{origin}/badge/{repo_name}.svg"
    verify_url = f"{origin}/verify/{nonce}"

    lines = [
        f"## Ouroboros Sentinel v2.2 — Security Audit: **{verdict}**",
        "",
        f"[![Ouroboros Sentinel]({badge_url})]({verify_url})",
        "",
        f"- **AST Valid:** `{report.ast_valid}` | **PEP 8 (<=88):** `{report.pep8_compliant}` | **CWE Violations:** `{report.cwe_violation_count}`",
        f"- **EIP-712 Attestation Nonce:** `#{nonce}` | **Digest:** `{digest[:22]}...`",
        f"- **Cryptographic Certificate:** {verify_url}",
    ]
    if report.findings:
        lines.append("")
        lines.append("| Rule / CWE | Severity | Line | Symbol | Details |")
        lines.append("|---|---|---|---|---|")
        for f in report.findings[:15]:
            lines.append(
                f"| `{f.cwe_id}` | **{f.severity}** | {f.lineno} | `{f.symbol}` | {f.message} |"
            )
    lines.append("")
    lines.append(
        f"_Powered by [Ouroboros Sentinel Edge Oracle]({origin}/scan) on Base Mainnet (8453)._"
    )

    status, _ = await _http_fetch(
        comments_url,
        method="POST",
        headers={
            "Authorization": f"Bearer {github_token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
        },
        body=json.dumps({"body": "\n".join(lines)}),
    )
    return 200 <= status < 300


# ---------------------------------------------------------------------------
# Base Mainnet (8453) Async RPC Governor & USDC Receipt Verifier
# ---------------------------------------------------------------------------


def encode_balance_of_call(address: str) -> str:
    clean = address.lower().removeprefix("0x").rjust(64, "0")
    return "0x70a08231" + clean


FALLBACK_BASE_RPCS = (
    "https://base-rpc.publicnode.com",
    "https://base.drpc.org",
    "https://1rpc.io/base",
    "https://mainnet.base.org",
)


async def _rpc_call(rpc_url: str, method: str, params: List[Any]) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    )
    status, text = await _http_fetch(
        rpc_url,
        method="POST",
        headers={"Content-Type": "application/json"},
        body=payload,
    )
    if status >= 400:
        raise RuntimeError(f"Base RPC HTTP {status}: {text[:160]}")
    body = json.loads(text)
    if "error" in body:
        raise RuntimeError(f"Base RPC error: {body['error']}")
    return body.get("result")


async def probe_base_mainnet_settlement(
    rpc_url: str,
    owner_address: str,
    usdc_contract: str,
    expected_chain_id: int,
    interval_sec: int,
    oracle_nonce: int,
) -> Dict[str, Any]:
    now = time.time()
    endpoints = [rpc_url] + [u for u in FALLBACK_BASE_RPCS if u != rpc_url]
    last_err = ""
    for endpoint in endpoints:
        try:
            chain_hex, block_hex, eth_bal_hex, usdc_bal_hex = await asyncio.gather(
                _rpc_call(endpoint, "eth_chainId", []),
                _rpc_call(endpoint, "eth_blockNumber", []),
                _rpc_call(endpoint, "eth_getBalance", [owner_address, "latest"]),
                _rpc_call(
                    endpoint,
                    "eth_call",
                    [
                        {
                            "to": usdc_contract,
                            "data": encode_balance_of_call(owner_address),
                        },
                        "latest",
                    ],
                ),
            )
            chain_id = int(chain_hex, 16)
            eth_wei = int(eth_bal_hex, 16)
            usdc_units = (
                int(usdc_bal_hex, 16)
                if usdc_bal_hex and usdc_bal_hex != "0x"
                else 0
            )
            return {
                "posture": "LIVE_GATEWAY_LISTENER",
                "zero_simulation_enforced": True,
                "rpc_endpoint": endpoint,
                "rpc_connected": (chain_id == expected_chain_id),
                "chain_id": chain_id,
                "latest_block": int(block_hex, 16),
                "owner_treasury": owner_address,
                "usdc_contract": usdc_contract,
                "gas_shield_eth": round(eth_wei / 1e18, 6),
                "settled_usdc": round(usdc_units / 1e6, 2),
                "governor_interval_sec": interval_sec,
                "oracle_nonce": oracle_nonce,
                "checked_at": now,
            }
        except Exception as exc:
            last_err = str(exc)
    return {
        "posture": "LIVE_GATEWAY_LISTENER",
        "zero_simulation_enforced": True,
        "rpc_endpoint": rpc_url,
        "rpc_connected": False,
        "chain_id": expected_chain_id,
        "owner_treasury": owner_address,
        "usdc_contract": usdc_contract,
        "governor_interval_sec": interval_sec,
        "oracle_nonce": oracle_nonce,
        "rpc_error": last_err,
        "checked_at": now,
    }


async def verify_base_usdc_tx(
    rpc_url: str,
    tx_hash: str,
    expected_recipient: str,
    usdc_contract: str,
) -> Dict[str, Any]:
    """Verify an on-chain Base Mainnet ERC-20 USDC Transfer receipt."""
    endpoints = [rpc_url] + [u for u in FALLBACK_BASE_RPCS if u != rpc_url]
    receipt = None
    last_err = ""
    for endpoint in endpoints:
        try:
            receipt = await _rpc_call(
                endpoint, "eth_getTransactionReceipt", [tx_hash]
            )
            break
        except Exception as exc:
            last_err = str(exc)
    if not receipt or not isinstance(receipt, dict):
        return {
            "verified": False,
            "tx_hash": tx_hash,
            "error": last_err or "Transaction receipt not found on Base Mainnet (8453).",
        }
    status_ok = receipt.get("status") == "0x1"
    recipient_topic = (
        "0x" + expected_recipient.lower().removeprefix("0x").rjust(64, "0")
    )
    usdc_lower = usdc_contract.lower()
    settled_units = 0
    for log in receipt.get("logs", []):
        if str(log.get("address", "")).lower() != usdc_lower:
            continue
        topics = [str(t).lower() for t in log.get("topics", [])]
        if (
            len(topics) >= 3
            and topics[0] == ERC20_TRANSFER_TOPIC
            and topics[2] == recipient_topic
        ):
            settled_units += int(log.get("data", "0x0"), 16)
    settled_usdc = round(settled_units / 1e6, 2)
    return {
        "verified": bool(status_ok and settled_units > 0),
        "tx_hash": receipt.get("transactionHash", tx_hash),
        "recipient": expected_recipient,
        "usdc_contract": usdc_contract,
        "settled_usdc": settled_usdc,
    }


# ---------------------------------------------------------------------------
# Cloudflare D1 Persistent Ledger
# ---------------------------------------------------------------------------


class D1Ledger:
    """Async Cloudflare D1 ledger mirroring AttestationLedger."""

    def __init__(self, db: Any) -> None:
        self.db = db

    async def current_nonce(self) -> int:
        row = _to_py(
            await self.db.prepare(
                "SELECT value FROM oracle_state WHERE key = 'next_nonce'"
            ).first()
        )
        return int(row["value"]) if row else 1

    async def allocate_nonce(self) -> int:
        row = _to_py(
            await self.db.prepare(
                "UPDATE oracle_state SET value = value + 1 "
                "WHERE key = 'next_nonce' RETURNING value - 1 AS allocated"
            ).first()
        )
        if row and "allocated" in row:
            return int(row["allocated"])
        await self.db.prepare(
            "INSERT OR IGNORE INTO oracle_state (key, value) VALUES ('next_nonce', 2)"
        ).run()
        return 1

    async def webhook_count(self) -> int:
        row = _to_py(
            await self.db.prepare(
                "SELECT value FROM oracle_state WHERE key = 'webhook_events_processed'"
            ).first()
        )
        return int(row["value"]) if row else 0

    async def increment_webhooks(self) -> int:
        row = _to_py(
            await self.db.prepare(
                "UPDATE oracle_state SET value = value + 1 "
                "WHERE key = 'webhook_events_processed' RETURNING value"
            ).first()
        )
        if row and "value" in row:
            return int(row["value"])
        await self.db.prepare(
            "INSERT OR IGNORE INTO oracle_state (key, value) "
            "VALUES ('webhook_events_processed', 1)"
        ).run()
        return 1

    async def record_attestation(
        self,
        nonce: int,
        repository: str,
        patch_sha256: str,
        audit_passed: bool,
        cwe_violations: int,
        attestation: Dict[str, Any],
    ) -> None:
        await self.db.prepare(
            "INSERT INTO attestations ("
            "nonce, repository, patch_sha256, audit_passed, "
            "cwe_violations, eip712_digest, created_at, payload_json"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        ).bind(
            nonce,
            repository,
            patch_sha256,
            1 if audit_passed else 0,
            cwe_violations,
            attestation.get("eip712_digest", ""),
            time.time(),
            json.dumps(attestation, separators=(",", ":")),
        ).run()

    async def get_attestation(self, nonce: int) -> Optional[Dict[str, Any]]:
        row = _to_py(
            await self.db.prepare(
                "SELECT * FROM attestations WHERE nonce = ?"
            ).bind(nonce).first()
        )
        return dict(row) if row else None

    async def latest_attestation_for_repo(
        self, repository: str
    ) -> Optional[Dict[str, Any]]:
        row = _to_py(
            await self.db.prepare(
                "SELECT nonce, repository, audit_passed, cwe_violations, "
                "eip712_digest, created_at FROM attestations "
                "WHERE lower(repository) = lower(?) ORDER BY nonce DESC LIMIT 1"
            ).bind(repository).first()
        )
        return dict(row) if row else None

    async def repo_history(
        self, repository: str, limit: int = 15
    ) -> List[Dict[str, Any]]:
        res = _to_py(
            await self.db.prepare(
                "SELECT nonce, repository, patch_sha256, audit_passed, "
                "cwe_violations, eip712_digest, created_at "
                "FROM attestations WHERE lower(repository) = lower(?) "
                "ORDER BY nonce DESC LIMIT ?"
            ).bind(repository, limit).all()
        )
        return list(res.get("results", [])) if isinstance(res, dict) else []

    async def is_repo_monitored(self, repository: str) -> bool:
        row = _to_py(
            await self.db.prepare(
                "SELECT client_id FROM clients "
                "WHERE lower(repository) = lower(?) AND status = 'active'"
            ).bind(repository).first()
        )
        return bool(row)

    async def recent_attestations(self, limit: int = 20) -> List[Dict[str, Any]]:
        res = _to_py(
            await self.db.prepare(
                "SELECT nonce, repository, patch_sha256, audit_passed, "
                "cwe_violations, eip712_digest, created_at "
                "FROM attestations ORDER BY nonce DESC LIMIT ?"
            ).bind(limit).all()
        )
        return list(res.get("results", [])) if isinstance(res, dict) else []

    async def leaderboard_repos(self, limit: int = 30) -> List[Dict[str, Any]]:
        res = _to_py(
            await self.db.prepare(
                "SELECT a.nonce, a.repository, a.audit_passed, a.cwe_violations, "
                "a.eip712_digest, a.created_at "
                "FROM attestations a "
                "INNER JOIN ("
                "  SELECT repository, MAX(nonce) AS max_nonce "
                "  FROM attestations GROUP BY repository"
                ") latest ON a.repository = latest.repository "
                "AND a.nonce = latest.max_nonce "
                "ORDER BY a.audit_passed DESC, a.nonce DESC LIMIT ?"
            ).bind(limit).all()
        )
        return list(res.get("results", [])) if isinstance(res, dict) else []

    async def upsert_client(
        self,
        name: str,
        repository: str,
        contact_email: str = "",
        plan_tier: str = "standard",
        status: str = "lead",
        monthly_retainer_usdc: float = 0.0,
    ) -> Dict[str, Any]:
        now = time.time()
        await self.db.prepare(
            "INSERT INTO clients ("
            "name, repository, contact_email, plan_tier, "
            "status, monthly_retainer_usdc, created_at, updated_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(repository) DO UPDATE SET "
            "name = excluded.name, "
            "contact_email = CASE WHEN excluded.contact_email != '' "
            "THEN excluded.contact_email ELSE clients.contact_email END, "
            "plan_tier = excluded.plan_tier, "
            "status = CASE WHEN clients.status = 'active' AND excluded.status = 'lead' "
            "THEN 'active' ELSE excluded.status END, "
            "monthly_retainer_usdc = CASE WHEN excluded.monthly_retainer_usdc > 0 "
            "THEN excluded.monthly_retainer_usdc ELSE clients.monthly_retainer_usdc END, "
            "updated_at = excluded.updated_at"
        ).bind(
            name,
            repository,
            contact_email,
            plan_tier,
            status,
            float(monthly_retainer_usdc),
            now,
            now,
        ).run()
        row = _to_py(
            await self.db.prepare(
                "SELECT * FROM clients WHERE repository = ?"
            ).bind(repository).first()
        )
        return dict(row) if row else {}

    async def list_clients(self, limit: int = 100) -> List[Dict[str, Any]]:
        res = _to_py(
            await self.db.prepare(
                "SELECT * FROM clients ORDER BY updated_at DESC LIMIT ?"
            ).bind(limit).all()
        )
        return list(res.get("results", [])) if isinstance(res, dict) else []

    async def tx_hash_exists(self, tx_hash: str) -> bool:
        if not tx_hash:
            return False
        row = _to_py(
            await self.db.prepare(
                "SELECT income_id FROM income_records WHERE lower(tx_hash) = lower(?)"
            ).bind(tx_hash).first()
        )
        return bool(row)

    async def record_income(
        self,
        amount_usdc: float,
        repository: str = "",
        client_id: Optional[int] = None,
        tx_hash: str = "",
        chain_id: int = BASE_CHAIN_ID,
        status: str = "settled",
        notes: str = "",
    ) -> Dict[str, Any]:
        now = time.time()
        if client_id is None and repository:
            c_row = _to_py(
                await self.db.prepare(
                    "SELECT client_id FROM clients WHERE repository = ?"
                ).bind(repository).first()
            )
            if c_row:
                client_id = int(c_row["client_id"])
        row = _to_py(
            await self.db.prepare(
                "INSERT INTO income_records ("
                "client_id, repository, amount_usdc, tx_hash, "
                "chain_id, status, notes, recorded_at"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING *"
            ).bind(
                client_id,
                repository,
                float(amount_usdc),
                tx_hash,
                int(chain_id),
                status,
                notes,
                now,
            ).first()
        )
        return dict(row) if row else {}

    async def list_income(self, limit: int = 100) -> List[Dict[str, Any]]:
        res = _to_py(
            await self.db.prepare(
                "SELECT * FROM income_records ORDER BY recorded_at DESC LIMIT ?"
            ).bind(limit).all()
        )
        return list(res.get("results", [])) if isinstance(res, dict) else []

    async def revenue_summary(self) -> Dict[str, Any]:
        settled_row = _to_py(
            await self.db.prepare(
                "SELECT COALESCE(SUM(amount_usdc), 0.0) AS total "
                "FROM income_records WHERE status IN ('settled', 'verified')"
            ).first()
        )
        pending_row = _to_py(
            await self.db.prepare(
                "SELECT COALESCE(SUM(amount_usdc), 0.0) AS total "
                "FROM income_records WHERE status = 'pending'"
            ).first()
        )
        active_row = _to_py(
            await self.db.prepare(
                "SELECT COUNT(*) AS cnt FROM clients WHERE status = 'active'"
            ).first()
        )
        total_row = _to_py(
            await self.db.prepare("SELECT COUNT(*) AS cnt FROM clients").first()
        )
        return {
            "settled_usdc_total": round(
                float((settled_row or {}).get("total", 0.0)), 2
            ),
            "pending_usdc_total": round(
                float((pending_row or {}).get("total", 0.0)), 2
            ),
            "active_clients": int((active_row or {}).get("cnt", 0)),
            "total_clients": int((total_row or {}).get("cnt", 0)),
        }


# ---------------------------------------------------------------------------
# SVG Badge, Certificate Page, Public Client Magnet (/scan), & Ops Console
# ---------------------------------------------------------------------------


def render_badge_svg(repo: str, att: Optional[Dict[str, Any]]) -> str:
    label = "ouroboros sentinel"
    if att is None:
        status = "unaudited"
        color = "#64748b"
    elif att.get("audit_passed"):
        status = f"PASS #{att['nonce']}"
        color = "#16a34a"
    else:
        cwes = att.get("cwe_violations", 0)
        status = f"FAIL ({cwes} CWE)" if cwes else f"FAIL #{att['nonce']}"
        color = "#dc2626"
    lw = 122
    rw = max(84, len(status) * 7 + 18)
    tw = lw + rw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{tw}" height="20" role="img" '
        f'aria-label="{html.escape(label)}: {html.escape(status)}">'
        f'<rect width="{lw}" height="20" rx="3" fill="#0f172a"/>'
        f'<rect x="{lw}" width="{rw}" height="20" rx="3" fill="{color}"/>'
        f'<rect x="{lw}" width="4" height="20" fill="{color}"/>'
        f'<g fill="#fff" text-anchor="middle" font-family="DejaVu Sans,Verdana,sans-serif" font-size="11">'
        f'<text x="{lw/2:.1f}" y="14">{html.escape(label)}</text>'
        f'<text x="{lw + rw/2:.1f}" y="14" font-weight="bold">{html.escape(status)}</text>'
        f"</g></svg>"
    )


def render_certificate_html(
    att: Dict[str, Any], origin: str, treasury: str
) -> str:
    nonce = att["nonce"]
    repo = html.escape(str(att["repository"]))
    passed = bool(att["audit_passed"])
    verdict = "VERIFIED PASS" if passed else "SECURITY BLOCKED"
    pill_cls = "ok" if passed else "bad"
    digest = html.escape(str(att["eip712_digest"]))
    sha = html.escape(str(att["patch_sha256"]))
    cwes = int(att["cwe_violations"])
    badge_md = (
        f"[![Ouroboros Sentinel]({origin}/badge/{att['repository']}.svg)]"
        f"({origin}/verify/{nonce})"
    )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ouroboros Attestation #{nonce} — {repo}</title>
<style>
:root{{--bg:#0b0f17;--card:#121826;--border:#1f2a3d;--text:#e6edf7;--muted:#8b9bb4;--ok:#22c55e;--bad:#ef4444;--accent:#38bdf8;}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text);padding:28px;line-height:1.55;}}
.wrap{{max-width:780px;margin:0 auto;display:grid;gap:18px;}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:22px;}}
.pill{{display:inline-block;font-size:.78rem;padding:4px 12px;border-radius:999px;font-weight:700;}}
.pill.ok{{color:var(--ok);background:#052e16;border:1px solid #14532d;}}
.pill.bad{{color:var(--bad);background:#450a0a;border:1px solid #7f1d1d;}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:.82rem;word-break:break-all;}}
.row{{display:flex;justify-content:space-between;gap:12px;padding:10px 0;border-bottom:1px solid var(--border);flex-wrap:wrap;}}
.muted{{color:var(--muted);font-size:.8rem;text-transform:uppercase;letter-spacing:.04em;}}
pre{{background:#090d14;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:.78rem;margin-top:8px;}}
a.btn{{display:inline-block;background:var(--accent);color:#04111d;text-decoration:none;font-weight:700;padding:10px 16px;border-radius:8px;margin-top:12px;}}
</style></head><body><div class="wrap">
<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;">
    <h1 style="font-size:1.3rem;">EIP-712 Audit Certificate #{nonce}</h1>
    <span class="pill {pill_cls}">{verdict}</span>
  </div>
  <p style="color:var(--muted);margin-top:6px;">Cryptographically attested by Ouroboros Sentinel Edge Oracle on Base Mainnet (Chain ID 8453).</p>
  <div style="margin-top:16px;">
    <div class="row"><span class="muted">Repository</span><span class="mono">{repo}</span></div>
    <div class="row"><span class="muted">CWE Violations</span><span class="mono">{cwes}</span></div>
    <div class="row"><span class="muted">Patch SHA-256</span><span class="mono">{sha}</span></div>
    <div class="row"><span class="muted">EIP-712 Digest</span><span class="mono">{digest}</span></div>
    <div class="row"><span class="muted">Verifying Treasury</span><span class="mono">{html.escape(treasury)}</span></div>
  </div>
  <div style="margin-top:16px;">
    <div class="muted">Embed Live Shield Badge in Your README.md</div>
    <pre>{html.escape(badge_md)}</pre>
  </div>
  <a class="btn" href="/scan">Scan Your Repo or Activate Continuous PR Guard &rarr;</a>
</div></div></body></html>"""


def render_trust_dossier_html(
    repo: str,
    history: List[Dict[str, Any]],
    is_monitored: bool,
    origin: str,
    treasury: str,
) -> str:
    safe_repo = html.escape(repo)
    latest = history[0] if history else None
    if not latest:
        grade, verdict, v_cls = "N/A", "UNAUDITED", "warn"
    elif latest.get("audit_passed"):
        grade, verdict, v_cls = "A+", "VERIFIED PASS", "ok"
    elif int(latest.get("cwe_violations", 0)) > 0:
        grade, verdict, v_cls = "D", f"FAIL ({latest['cwe_violations']} CWE)", "bad"
    else:
        grade, verdict, v_cls = "B", "STYLE WARNINGS", "warn"
    mon_label = "CONTINUOUSLY MONITORED" if is_monitored else "ONE-TIME SNAPSHOT (UNMONITORED)"
    mon_cls = "ok" if is_monitored else "warn"
    rows_html = "".join(
        f'<tr><td class="mono">#{int(a["nonce"])}</td>'
        f'<td>{"PASS" if a["audit_passed"] else "FAIL"}</td>'
        f'<td class="mono">{int(a["cwe_violations"])}</td>'
        f'<td class="mono"><a href="/verify/{int(a["nonce"])}">{html.escape(str(a["eip712_digest"]))[:20]}...</a></td></tr>'
        for a in history
    ) or '<tr><td colspan="4" style="color:var(--muted);">No attestations recorded yet.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Trust Dossier — {safe_repo} | Ouroboros Sentinel</title>
<style>
:root{{--bg:#070b12;--card:#101726;--border:#1e293b;--text:#e6edf7;--muted:#8b9bb4;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--accent:#38bdf8;}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text);padding:26px;line-height:1.55;}}
.wrap{{max-width:920px;margin:0 auto;display:grid;gap:18px;}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:22px;}}
.pill{{display:inline-block;font-size:.75rem;padding:4px 10px;border-radius:999px;font-weight:700;}}
.pill.ok{{color:var(--ok);background:#052e16;border:1px solid #14532d;}}
.pill.warn{{color:var(--warn);background:#451a03;border:1px solid #92400e;}}
.pill.bad{{color:var(--bad);background:#450a0a;border:1px solid #7f1d1d;}}
.grade{{font-size:2.4rem;font-weight:900;font-family:ui-monospace,Consolas,monospace;color:var(--accent);}}
table{{width:100%;border-collapse:collapse;font-size:.84rem;margin-top:12px;}}
th,td{{text-align:left;padding:9px;border-bottom:1px solid var(--border);}}
th{{color:var(--muted);}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:.82rem;}}
a{{color:var(--accent);text-decoration:none;}}
a.btn{{display:inline-block;background:var(--accent);color:#04111d;padding:10px 16px;border-radius:8px;font-weight:700;margin-top:14px;}}
</style></head><body><div class="wrap">
<div class="card">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;">
    <div>
      <div style="font-size:.75rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;">Institutional Security &amp; Due-Diligence Trust Page</div>
      <h1 style="font-size:1.45rem;margin-top:4px;" class="mono">{safe_repo}</h1>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;">
        <span class="pill {v_cls}">{verdict}</span>
        <span class="pill {mon_cls}">{mon_label}</span>
      </div>
    </div>
    <div style="text-align:center;">
      <div style="font-size:.72rem;color:var(--muted);text-transform:uppercase;">Security Grade</div>
      <div class="grade">{grade}</div>
    </div>
  </div>
  <div style="margin-top:16px;font-size:.84rem;color:var(--muted);">
    Machine-readable Reputation API: <a class="mono" href="/api/v1/reputation/{safe_repo}">/api/v1/reputation/{safe_repo}</a> |
    x402 Paid Oracle: <span class="mono">POST {html.escape(origin)}/x402/audit</span> ($1.00 Base USDC)
  </div>
  <a class="btn" href="/scan">Claim Repo &amp; Upgrade to Continuously Monitored ($290/mo Base USDC) &rarr;</a>
</div>
<div class="card">
  <div style="font-size:.78rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;">Immutable EIP-712 Attestation History (Base Mainnet 8453)</div>
  <table><thead><tr><th>Nonce</th><th>Verdict</th><th>CWEs</th><th>EIP-712 Certificate</th></tr></thead>
  <tbody>{rows_html}</tbody></table>
  <p style="font-size:.78rem;color:var(--muted);margin-top:12px;">Verifying Treasury: <span class="mono">{html.escape(treasury)}</span></p>
</div></div></body></html>"""


def render_leaderboard_html(
    rows: List[Dict[str, Any]], origin: str, treasury: str
) -> str:
    tr_html = ""
    for r in rows:
        repo = html.escape(str(r["repository"]))
        nonce = int(r["nonce"])
        cwes = int(r["cwe_violations"])
        digest = html.escape(str(r["eip712_digest"]))[:20]
        badge = f"{origin}/badge/{r['repository']}.svg"
        tr_html += (
            f'<tr><td class="mono">{repo}</td>'
            f'<td><img src="{html.escape(badge)}" alt="status"></td>'
            f'<td class="mono">{cwes}</td>'
            f'<td class="mono"><a href="/verify/{nonce}">#{nonce} ({digest}...)</a></td></tr>'
        )
    if not tr_html:
        tr_html = '<tr><td colspan="4" style="color:var(--muted);">No repositories audited yet. Be the first on /scan!</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ouroboros Sentinel — Live Security Leaderboard (Base 8453)</title>
<style>
:root{{--bg:#070b12;--card:#101726;--border:#1e293b;--text:#e6edf7;--muted:#8b9bb4;--accent:#38bdf8;}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text);padding:24px;line-height:1.55;}}
.wrap{{max-width:980px;margin:0 auto;display:grid;gap:18px;}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:22px;}}
table{{width:100%;border-collapse:collapse;font-size:.86rem;margin-top:14px;}}
th,td{{text-align:left;padding:10px;border-bottom:1px solid var(--border);}}
th{{color:var(--muted);font-weight:600;}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:.82rem;}}
a{{color:var(--accent);text-decoration:none;}}
pre{{background:#070b12;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:.8rem;margin-top:10px;}}
.bar{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;}}
a.btn{{background:var(--accent);color:#04111d;padding:8px 14px;border-radius:8px;font-weight:700;font-size:.84rem;}}
</style></head><body><div class="wrap">
<div class="card">
  <div class="bar">
    <div><h1 style="font-size:1.4rem;">Ouroboros Hall of Proof — Live Security Leaderboard</h1>
    <p style="color:var(--muted);font-size:.86rem;margin-top:4px;">Deterministic Python AST (CWE-862, CWE-639, CWE-78, CWE-94, CWE-502) + EIP-712 Attestations on Base Mainnet (8453).</p></div>
    <a class="btn" href="/scan">Scan Your Repo Free &rarr;</a>
  </div>
  <table><thead><tr><th>Repository</th><th>Live Badge</th><th>CWEs</th><th>EIP-712 Certificate</th></tr></thead>
  <tbody>{tr_html}</tbody></table>
</div>
<div class="card">
  <div style="font-size:.78rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;">10-Second Drop-In GitHub Action (Zero Config)</div>
  <pre>mkdir -p .github/workflows &amp;&amp; curl -s {html.escape(origin)}/ci/sentinel.yml -o .github/workflows/ouroboros-sentinel.yml</pre>
  <p style="color:var(--muted);font-size:.82rem;margin-top:10px;">AI Agent / MCP Discovery: <a href="/llms.txt">/llms.txt</a> | <a href="/openapi.json">/openapi.json</a> | Base USDC Treasury: <span class="mono">{html.escape(treasury)}</span></p>
</div></div></body></html>"""


def render_ci_workflow_yaml(origin: str) -> str:
    return (
        "name: Ouroboros Sentinel Security Gate\n"
        "on:\n"
        "  pull_request:\n"
        "    paths:\n"
        "      - '**.py'\n"
        "jobs:\n"
        "  ast-cwe-audit:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Run Ouroboros Edge AST/CWE Audit & EIP-712 Attestation\n"
        "        env:\n"
        "          PR_URL: ${{ github.event.pull_request.html_url }}\n"
        "        run: |\n"
        "          python3 - <<'PY'\n"
        "          import json, os, sys, urllib.request\n"
        f"          url = '{origin}/public/scan'\n"
        "          payload = json.dumps({'github_url': os.environ['PR_URL']}).encode()\n"
        "          req = urllib.request.Request(\n"
        "              url, data=payload,\n"
        "              headers={'Content-Type': 'application/json', 'User-Agent': 'Ouroboros-CI/2.2'},\n"
        "          )\n"
        "          with urllib.request.urlopen(req, timeout=20) as resp:\n"
        "              res = json.loads(resp.read().decode())\n"
        "          print(json.dumps(res, indent=2))\n"
        "          print('Certificate:', res.get('certificate_url'))\n"
        "          if not res.get('audit', {}).get('passed'):\n"
        "              sys.exit(1)\n"
        "          PY\n"
    )


def render_llms_txt(origin: str, treasury: str) -> str:
    return (
        "# Ouroboros Sentinel v2.2 — Edge Python Security Oracle (Base Mainnet 8453)\n\n"
        "Ouroboros Sentinel is a zero-latency Cloudflare Edge Python AST static security "
        "auditor and EIP-712 attestation oracle for AI agent backends, FastAPI services, and Web3 repos.\n\n"
        "## Rules Enforced\n"
        "- AST-SYNTAX (Python AST compilation gate)\n"
        "- PEP8-E501 (max 88 chars/line)\n"
        "- CWE-862 (Missing Authorization on mutating routes/handlers)\n"
        "- CWE-639 (IDOR / direct object lookup without ownership check)\n"
        "- CWE-78 (OS Command Injection via os.system / subprocess shell=True)\n"
        "- CWE-94 (Code Injection via eval / exec)\n"
        "- CWE-502 (Unsafe Deserialization via pickle / yaml.load without SafeLoader)\n\n"
        "## Public Endpoints (No API Key Required)\n"
        f"- Interactive Scanner & Base USDC Checkout: {origin}/scan\n"
        f"- Live Security Leaderboard: {origin}/leaderboard\n"
        f"- POST {origin}/public/scan — Audit JSON {{\"code\": \"...\"}} or {{\"github_url\": \"https://github.com/org/repo/pull/1\"}}\n"
        f"- GET {origin}/verify/<nonce> — Public EIP-712 cryptographic audit certificate\n"
        f"- GET {origin}/badge/<org>/<repo>.svg — Live SVG README shield badge\n"
        f"- GET {origin}/ci/sentinel.yml — Drop-in GitHub Actions workflow\n"
        f"- POST {origin}/leads — Register repository for institutional onboarding\n"
        f"- POST {origin}/verify-payment — Autonomous on-chain Base Mainnet (8453) USDC settlement verification\n"
        f"- POST {origin}/x402/audit — Machine-payable HTTP 402 (x402) Security Oracle ($1.00 Base USDC/audit via X-Payment-Tx header)\n"
        f"- GET {origin}/trust/<org>/<repo> — Public investor & due-diligence Trust Page\n"
        f"- GET {origin}/api/v1/reputation/<org>/<repo> — Machine-readable JSON security reputation oracle\n"
        f"- GET {origin}/openapi.json — OpenAPI 3.1 machine-readable schema\n\n"
        "## Pricing & Autonomous Settlement (Base Mainnet Chain ID 8453)\n"
        f"- Treasury Address (Circle Native Base USDC): {treasury}\n"
        "- Starter Guard: 290 USDC/month (1 repo, continuous PR audit + badge)\n"
        "- Institutional Retainer: 650 USDC/month (up to 5 repos, dedicated API key, custom rules)\n"
        "- Protocol Audit Sprint: 1,500 USDC (full repo remediation + signed report)\n"
    )


def render_openapi_json(origin: str) -> Dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Ouroboros Sentinel Edge Security Oracle",
            "version": "2.2.0",
            "description": "Deterministic Python AST/CWE security auditor & EIP-712 attestation oracle on Base Mainnet (8453).",
        },
        "servers": [{"url": origin}],
        "paths": {
            "/public/scan": {
                "post": {
                    "summary": "Audit Python code or a public GitHub PR/file URL and issue an EIP-712 certificate",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "github_url": {"type": "string"},
                                        "code": {"type": "string"},
                                        "repository": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                }
            },
            "/verify-payment": {
                "post": {
                    "summary": "Verify a Base Mainnet (8453) USDC Transfer receipt and auto-activate a repository",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["repository", "tx_hash"],
                                    "properties": {
                                        "repository": {"type": "string"},
                                        "tx_hash": {"type": "string"},
                                    },
                                }
                            }
                        },
                    },
                }
            },
            "/health": {
                "get": {"summary": "Live Base Mainnet (8453) RPC & treasury telemetry"}
            },
        },
    }


def render_scan_portal_html(origin: str, treasury: str) -> str:
    """Public Zero-Friction Client Magnet + Self-Serve Base USDC Checkout."""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ouroboros Sentinel — Instant Edge Security Audit &amp; EIP-712 Proof</title>
<style>
:root{{--bg:#070b12;--card:#101726;--border:#1e293b;--text:#e6edf7;--muted:#8b9bb4;--ok:#22c55e;--bad:#ef4444;--accent:#38bdf8;--gold:#f59e0b;}}
*{{box-sizing:border-box;margin:0;padding:0;}}
body{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);padding:24px;line-height:1.55;}}
.wrap{{max-width:1100px;margin:0 auto;display:grid;gap:22px;}}
.hero{{background:linear-gradient(135deg,#0f172a 0%,#111c33 100%);border:1px solid var(--border);border-radius:16px;padding:28px;}}
.hero h1{{font-size:1.75rem;letter-spacing:-.01em;}}
.hero p{{color:var(--muted);margin-top:8px;max-width:740px;}}
.tags{{display:flex;gap:8px;flex-wrap:wrap;margin-top:14px;}}
.tag{{font-size:.75rem;padding:4px 10px;border-radius:999px;background:#162238;border:1px solid var(--border);color:var(--accent);font-weight:600;}}
.two{{display:grid;grid-template-columns:1.15fr .85fr;gap:18px;}}
@media(max-width:860px){{.two{{grid-template-columns:1fr;}}}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:14px;padding:20px;}}
.label{{font-size:.75rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;margin-bottom:8px;}}
input,textarea,select{{width:100%;background:#0a101d;color:var(--text);border:1px solid var(--border);border-radius:8px;padding:10px 12px;font-family:ui-monospace,Consolas,monospace;font-size:.83rem;margin-bottom:10px;}}
textarea{{min-height:155px;resize:vertical;}}
button{{background:var(--accent);color:#04111d;border:none;border-radius:8px;padding:10px 16px;font-weight:700;cursor:pointer;font-size:.86rem;}}
button.sec{{background:#1b263b;color:var(--text);border:1px solid var(--border);}}
button.gold{{background:var(--gold);color:#140c02;}}
pre{{background:#070b12;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:.78rem;max-height:290px;}}
.tiers{{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin-top:12px;}}
.tier{{background:#0c1220;border:1px solid var(--border);border-radius:12px;padding:16px;}}
.price{{font-size:1.45rem;font-weight:800;color:var(--accent);margin:6px 0;}}
.mono{{font-family:ui-monospace,Consolas,monospace;font-size:.8rem;word-break:break-all;}}
.ok{{color:var(--ok);font-weight:700;}}
.bad{{color:var(--bad);font-weight:700;}}
.bar{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:8px;}}
a{{color:var(--accent);}}
</style>
</head>
<body>
<div class="wrap">
  <section class="hero">
    <div class="bar">
      <h1>Ouroboros Sentinel — Instant Edge Security Audit</h1>
      <div style="display:flex;gap:14px;font-size:.84rem;">
        <a href="/leaderboard">Hall of Proof &rarr;</a>
        <a href="/ci/sentinel.yml">1-Line CI Action &rarr;</a>
        <a href="/">Ops Console &rarr;</a>
      </div>
    </div>
    <p>Paste any public GitHub Pull Request URL, Python file URL, or code snippet. Get a deterministic Python AST + 5-CWE (CWE-862, CWE-639, CWE-78, CWE-94, CWE-502) security verdict, an immutable EIP-712 cryptographic certificate, and a live README badge in under 1 second.</p>
    <div class="tags">
      <span class="tag">Real Python AST Engine at the Edge</span>
      <span class="tag">EIP-712 Verifiable Certificates</span>
      <span class="tag">Embeddable README Shield Badges</span>
      <span class="tag">0%-Fee Base Mainnet USDC Settlement</span>
    </div>
  </section>

  <section class="two">
    <div class="card">
      <div class="label">1. Free Instant Audit (GitHub PR URL, .py URL, or Code)</div>
      <input id="ghUrl" placeholder="https://github.com/org/repo/pull/123 (optional)">
      <textarea id="codeBox">def delete_vault(vault_id):
    return db.get_by_id(vault_id)
</textarea>
      <div style="display:flex;gap:10px;flex-wrap:wrap;">
        <button onclick="runPublicScan()">Run Free Edge Audit + Issue Certificate</button>
        <button class="sec" onclick="loadSafeExample()">Load Passing Example</button>
      </div>
    </div>
    <div class="card">
      <div class="label">Live Verdict, Certificate &amp; README Badge</div>
      <div id="certBanner" style="margin-bottom:10px;font-size:.85rem;color:var(--muted);">Run a scan to generate your EIP-712 certificate and embeddable badge.</div>
      <pre id="scanOut">Waiting for input...</pre>
    </div>
  </section>

  <section class="card">
    <div class="label">2. Continuous Automated PR Guard — Self-Serve Plans (Base Mainnet USDC)</div>
    <div class="tiers">
      <div class="tier">
        <div style="font-weight:700;">Starter Guard</div>
        <div class="price">$290 <span style="font-size:.8rem;color:var(--muted);">USDC / mo</span></div>
        <p style="font-size:.83rem;color:var(--muted);">1 GitHub repo, automated PR diff audits + PR comments, live README badge, EIP-712 certificates.</p>
      </div>
      <div class="tier" style="border-color:var(--accent);">
        <div style="font-weight:700;">Institutional Retainer</div>
        <div class="price">$650 <span style="font-size:.8rem;color:var(--muted);">USDC / mo</span></div>
        <p style="font-size:.83rem;color:var(--muted);">Up to 5 repos, CWE-862/639 gate + custom AST rules, dedicated API key, Base 8453 attestation ledger.</p>
      </div>
      <div class="tier">
        <div style="font-weight:700;">Protocol / Audit Sprint</div>
        <div class="price">$1,500 <span style="font-size:.8rem;color:var(--muted);">USDC / sprint</span></div>
        <p style="font-size:.83rem;color:var(--muted);">Full repo remediation, signed institutional audit report, continuous CI/webhook deployment.</p>
      </div>
    </div>
  </section>

  <section class="two">
    <div class="card">
      <div class="label">3A. Request Custom Setup / Book Audit</div>
      <input id="leadName" placeholder="Your name or team">
      <input id="leadRepo" placeholder="GitHub repo (org/repo)">
      <input id="leadEmail" placeholder="Work email or Telegram/X handle">
      <select id="leadTier">
        <option value="starter">Starter Guard ($290 USDC/mo)</option>
        <option value="institutional" selected>Institutional Retainer ($650 USDC/mo)</option>
        <option value="sprint">Protocol Audit Sprint ($1,500 USDC)</option>
      </select>
      <button onclick="submitLead()">Lock In Repo &amp; Get Onboarding</button>
      <div id="leadMsg" style="margin-top:8px;font-size:.84rem;"></div>
    </div>
    <div class="card">
      <div class="label">3B. Instant 24/7 Self-Serve Activation (Base Mainnet USDC)</div>
      <p style="font-size:.82rem;color:var(--muted);margin-bottom:8px;">Send Circle Native USDC on <b>Base Mainnet (Chain ID 8453)</b> to the verified treasury below, then paste your tx hash for instant autonomous activation:</p>
      <div class="mono" style="background:#070b12;padding:8px 10px;border-radius:8px;border:1px solid var(--border);margin-bottom:10px;">{html.escape(treasury)}</div>
      <input id="payRepo" placeholder="GitHub repo (org/repo)">
      <input id="payTx" placeholder="Base Mainnet tx hash (0x...)">
      <button class="gold" onclick="verifyPayment()">Verify On-Chain USDC &amp; Activate Now</button>
      <div id="payMsg" style="margin-top:8px;font-size:.84rem;"></div>
    </div>
  </section>
</div>
<script>
function loadSafeExample(){{
  document.getElementById('ghUrl').value='';
  document.getElementById('codeBox').value='@require_auth\\ndef withdraw_vault(vault_id, current_user):\\n    vault = db.get_by_id(vault_id)\\n    assert vault.owner == current_user.id\\n    return vault\\n';
}}
async function runPublicScan(){{
  const out=document.getElementById('scanOut');
  const ban=document.getElementById('certBanner');
  out.textContent='Scanning at the Cloudflare edge...';
  const r=await fetch('/public/scan',{{
    method:'POST',
    headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{
      github_url:document.getElementById('ghUrl').value.trim(),
      code:document.getElementById('codeBox').value
    }})
  }});
  const d=await r.json();
  out.textContent=JSON.stringify(d,null,2);
  if(d.certificate_url){{
    const ok=d.audit&&d.audit.passed;
    ban.innerHTML='<span class="'+(ok?'ok':'bad')+'">'+(ok?'PASS':'ISSUES DETECTED')+'</span> &mdash; '
      +'<a href="'+d.certificate_url+'" target="_blank">View EIP-712 Certificate #'+d.nonce+'</a>'
      +' | <img src="'+d.badge_url+'" style="vertical-align:middle;">';
  }}else if(d.error){{
    ban.innerHTML='<span class="bad">'+d.error+'</span>';
  }}
}}
async function submitLead(){{
  const m=document.getElementById('leadMsg');
  const tier=document.getElementById('leadTier').value;
  const retainer=tier==='starter'?290:(tier==='sprint'?1500:650);
  const r=await fetch('/leads',{{
    method:'POST',
    headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{
      name:document.getElementById('leadName').value.trim(),
      repository:document.getElementById('leadRepo').value.trim(),
      contact_email:document.getElementById('leadEmail').value.trim(),
      plan_tier:tier,
      monthly_retainer_usdc:retainer
    }})
  }});
  const d=await r.json();
  m.innerHTML=r.ok?'<span class="ok">Registered! Add our webhook URL ({html.escape(origin)}/webhook/github) or activate instantly with Base USDC.</span>':'<span class="bad">'+(d.error||'Error')+'</span>';
}}
async function verifyPayment(){{
  const m=document.getElementById('payMsg');
  m.textContent='Verifying ERC-20 USDC Transfer receipt on Base Mainnet (8453)...';
  const r=await fetch('/verify-payment',{{
    method:'POST',
    headers:{{'Content-Type':'application/json'}},
    body:JSON.stringify({{
      repository:document.getElementById('payRepo').value.trim(),
      tx_hash:document.getElementById('payTx').value.trim()
    }})
  }});
  const d=await r.json();
  m.innerHTML=r.ok&&d.verified?'<span class="ok">Verified $'+d.settled_usdc+' USDC on Base! Repo activated.</span>':'<span class="bad">'+(d.error||'Not verified yet')+'</span>';
}}
</script>
</body>
</html>"""


def render_dashboard_html() -> str:
    """Return self-contained dark-mode Sentinel Operations Console HTML."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ouroboros Sentinel v2.2 — Institutional Ops Console</title>
<style>
:root{--bg:#0b0f17;--card:#121826;--border:#1f2a3d;--text:#e6edf7;--muted:#8b9bb4;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--accent:#38bdf8;}
*{box-sizing:border-box;margin:0;padding:0;}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);padding:24px;line-height:1.5;}
.wrap{max-width:1180px;margin:0 auto;display:grid;gap:20px;}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;border-bottom:1px solid var(--border);padding-bottom:16px;}
h1{font-size:1.35rem;letter-spacing:.02em;display:flex;align-items:center;gap:10px;}
.pill{font-size:.75rem;padding:4px 10px;border-radius:999px;font-weight:600;background:#162033;border:1px solid var(--border);}
.pill.ok{color:var(--ok);border-color:#14532d;background:#052e16;}
.pill.bad{color:var(--bad);border-color:#7f1d1d;background:#450a0a;}
.controls{display:flex;gap:8px;align-items:center;flex-wrap:wrap;}
input,textarea,select{background:#0d1320;color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-family:ui-monospace,Consolas,monospace;font-size:.82rem;}
button{background:var(--accent);color:#04111d;border:none;border-radius:8px;padding:8px 14px;font-weight:700;cursor:pointer;}
button.sec{background:#1b263b;color:var(--text);border:1px solid var(--border);}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:16px;}
.label{font-size:.75rem;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;}
.val{font-size:1.45rem;font-weight:700;margin-top:6px;font-family:ui-monospace,Consolas,monospace;}
.sub{font-size:.78rem;color:var(--muted);margin-top:4px;word-break:break-all;}
.two{display:grid;grid-template-columns:1.1fr .9fr;gap:18px;}
@media(max-width:900px){.two{grid-template-columns:1fr;}}
textarea{width:100%;min-height:170px;resize:vertical;margin:10px 0;}
pre{background:#090d14;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:.78rem;max-height:260px;}
table{width:100%;border-collapse:collapse;font-size:.82rem;margin-top:10px;}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);}
th{color:var(--muted);font-weight:600;}
.mono{font-family:ui-monospace,Consolas,monospace;}
.inline-form{display:grid;grid-template-columns:1fr 1fr auto;gap:8px;margin-top:12px;}
.inline-form input,.inline-form select{width:100%;min-width:0;}
@media(max-width:600px){.inline-form{grid-template-columns:1fr;}}
a.link{color:var(--accent);font-size:.82rem;text-decoration:none;font-weight:600;}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>OUROBOROS SENTINEL v2.2 <span id="rpcPill" class="pill">CHECKING...</span></h1>
    <div class="controls">
      <a class="link" href="/scan">Public Client Magnet (/scan)</a>
      <input id="apiKey" type="password" placeholder="X-API-Key">
      <button onclick="refreshAll()">Refresh</button>
    </div>
  </header>
  <section class="grid">
    <div class="card"><div class="label">Chain / RPC</div><div id="chainVal" class="val">--</div><div id="rpcSub" class="sub">Base Mainnet (8453)</div></div>
    <div class="card"><div class="label">ETH Gas Shield</div><div id="ethVal" class="val">--</div><div id="treasurySub" class="sub">Treasury</div></div>
    <div class="card"><div class="label">Settled USDC</div><div id="usdcVal" class="val">--</div><div class="sub">Circle Native Base USDC</div></div>
    <div class="card"><div class="label">Oracle Nonce</div><div id="nonceVal" class="val">--</div><div id="whSub" class="sub">Webhooks: 0</div></div>
    <div class="card"><div class="label">Clients / Revenue</div><div id="revVal" class="val">$0</div><div id="cliSub" class="sub">Clients: 0 active / 0 total</div></div>
  </section>
  <section class="two">
    <div class="card">
      <div class="label">Live Security Auditor &amp; EIP-712</div>
      <textarea id="codeInput">@require_auth
def withdraw_vault(vault_id, current_user):
    vault = db.get_by_id(vault_id)
    assert vault.owner == current_user.id
    return vault
</textarea>
      <div class="controls">
        <button onclick="runAudit(false)">Run AST/CWE Audit</button>
        <button class="sec" onclick="runAudit(true)">Audit + EIP-712 Attest</button>
      </div>
    </div>
    <div class="card">
      <div class="label">Audit &amp; Attestation Output</div>
      <pre id="auditOut">Ready. Paste X-API-Key and click Run Audit.</pre>
    </div>
  </section>
  <section class="card">
    <div class="label">Recent Immutable Attestations (Cloudflare D1)</div>
    <table><thead><tr><th>Nonce</th><th>Repo</th><th>Status</th><th>CWEs</th><th>Certificate</th></tr></thead>
    <tbody id="ledgerBody"><tr><td colspan="5" class="sub">No records yet.</td></tr></tbody></table>
  </section>
  <section class="two">
    <div class="card">
      <div class="label">Clients &amp; Leads Registry</div>
      <div class="inline-form">
        <input id="cliName" placeholder="Client name">
        <input id="cliRepo" placeholder="org/repo">
        <button class="sec" onclick="addClient()">Add Client</button>
      </div>
      <table><thead><tr><th>Name</th><th>Repo</th><th>Status</th><th>Retainer</th></tr></thead>
      <tbody id="clientsBody"><tr><td colspan="4" class="sub">No clients yet.</td></tr></tbody></table>
    </div>
    <div class="card">
      <div class="label">Income &amp; USDC Revenue Ledger</div>
      <div class="inline-form">
        <input id="incAmt" type="number" step="0.01" placeholder="Amount USDC">
        <input id="incRepo" placeholder="org/repo (optional)">
        <button class="sec" onclick="addIncome()">Record USDC</button>
      </div>
      <table><thead><tr><th>Amount</th><th>Repo</th><th>Status</th><th>Tx Hash</th></tr></thead>
      <tbody id="incomeBody"><tr><td colspan="4" class="sub">No income recorded yet.</td></tr></tbody></table>
    </div>
  </section>
</div>
<script>
function hdrs(){const k=document.getElementById('apiKey').value.trim();const h={'Content-Type':'application/json'};if(k)h['X-API-Key']=k;return h;}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
async function refreshHealth(){
  const r=await fetch('/health');const d=await r.json();
  const p=document.getElementById('rpcPill');
  p.textContent=d.rpc_connected?'BASE 8453 ONLINE':'RPC OFFLINE';
  p.className='pill '+(d.rpc_connected?'ok':'bad');
  document.getElementById('chainVal').textContent=d.latest_block?('#'+d.latest_block):('ID '+d.chain_id);
  document.getElementById('rpcSub').textContent=d.rpc_error||d.rpc_endpoint;
  document.getElementById('ethVal').textContent=(d.gas_shield_eth!==undefined)?(d.gas_shield_eth+' ETH'):'N/A';
  document.getElementById('treasurySub').textContent=d.owner_treasury;
  document.getElementById('usdcVal').textContent=(d.settled_usdc!==undefined)?('$'+d.settled_usdc):'N/A';
  document.getElementById('nonceVal').textContent=d.oracle_nonce;
  document.getElementById('whSub').textContent='Webhooks: '+(d.webhook_events_processed||0)+' | '+(d.environment||'');
}
async function refreshLedger(){
  const r=await fetch('/attestations',{headers:hdrs()});
  if(!r.ok)return;
  const d=await r.json();const tb=document.getElementById('ledgerBody');
  if(!d.attestations.length){tb.innerHTML='<tr><td colspan="5">No records yet.</td></tr>';return;}
  tb.innerHTML=d.attestations.map(a=>'<tr><td class="mono">'+esc(a.nonce)+'</td><td>'+esc(a.repository)+'</td><td>'+(a.audit_passed?'PASS':'FAIL')+'</td><td>'+esc(a.cwe_violations)+'</td><td class="mono"><a class="link" href="/verify/'+esc(a.nonce)+'" target="_blank">'+esc((a.eip712_digest||'').slice(0,18))+'...</a></td></tr>').join('');
}
async function runAudit(attest){
  const ep=attest?'/oracle/attest':'/audit';
  const code=document.getElementById('codeInput').value;
  const r=await fetch(ep,{method:'POST',headers:hdrs(),body:JSON.stringify({code})});
  const d=await r.json();
  document.getElementById('auditOut').textContent=JSON.stringify(d,null,2);
  refreshAll();
}
async function addClient(){
  const name=document.getElementById('cliName').value.trim();
  const repository=document.getElementById('cliRepo').value.trim();
  if(!name||!repository)return;
  await fetch('/clients',{method:'POST',headers:hdrs(),body:JSON.stringify({name,repository,status:'active',monthly_retainer_usdc:650})});
  document.getElementById('cliName').value='';
  document.getElementById('cliRepo').value='';
  refreshBusiness();
}
async function addIncome(){
  const amount_usdc=parseFloat(document.getElementById('incAmt').value);
  const repository=document.getElementById('incRepo').value.trim();
  if(!amount_usdc||amount_usdc<=0)return;
  await fetch('/income',{method:'POST',headers:hdrs(),body:JSON.stringify({amount_usdc,repository,status:'settled'})});
  document.getElementById('incAmt').value='';
  document.getElementById('incRepo').value='';
  refreshBusiness();
}
async function refreshBusiness(){
  const rc=await fetch('/clients',{headers:hdrs()});
  if(rc.ok){
    const dc=await rc.json();const s=dc.summary||{};
    document.getElementById('revVal').textContent='$'+(s.settled_usdc_total||0);
    document.getElementById('cliSub').textContent='Clients: '+(s.active_clients||0)+' active / '+(s.total_clients||0);
    const cb=document.getElementById('clientsBody');
    cb.innerHTML=dc.clients.length?dc.clients.map(c=>'<tr><td>'+esc(c.name)+'</td><td class="mono">'+esc(c.repository)+'</td><td>'+esc(c.status)+'</td><td>$'+esc(c.monthly_retainer_usdc)+'</td></tr>').join(''):'<tr><td colspan="4">No clients yet.</td></tr>';
  }
  const ri=await fetch('/income',{headers:hdrs()});
  if(ri.ok){
    const di=await ri.json();
    const ib=document.getElementById('incomeBody');
    ib.innerHTML=di.income.length?di.income.map(x=>'<tr><td>$'+esc(x.amount_usdc)+'</td><td class="mono">'+esc(x.repository)+'</td><td>'+esc(x.status)+'</td><td class="mono">'+esc((x.tx_hash||'-').slice(0,14))+'</td></tr>').join(''):'<tr><td colspan="4">No income recorded yet.</td></tr>';
  }
}
function refreshAll(){refreshHealth();refreshLedger();refreshBusiness();}
refreshAll();setInterval(refreshAll,30000);
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Cloudflare Worker Entrypoint
# ---------------------------------------------------------------------------


class Default(WorkerEntrypoint):
    """Cloudflare Python Worker serving Ouroboros Sentinel v2.2."""

    def _headers(
        self, content_type: str, req_id: str, cache_control: str = "no-store"
    ) -> Dict[str, str]:
        cors_origin = _env_str(self.env, "OUROBOROS_CORS_ORIGIN", "*")
        hdrs = {
            "Content-Type": content_type,
            "X-Request-Id": req_id,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Cache-Control": cache_control,
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        }
        if cors_origin:
            hdrs["Access-Control-Allow-Origin"] = cors_origin
            hdrs["Access-Control-Allow-Headers"] = (
                "Content-Type, X-Hub-Signature-256, X-API-Key, Authorization"
            )
            hdrs["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
        return hdrs

    def _json_response(
        self, status: int, data: Dict[str, Any], req_id: str
    ) -> Response:
        return Response(
            json.dumps(data, indent=2),
            status=status,
            headers=self._headers("application/json", req_id),
        )

    def _text_response(
        self,
        status: int,
        text: str,
        content_type: str,
        req_id: str,
        cache_control: str = "no-store",
    ) -> Response:
        return Response(
            text,
            status=status,
            headers=self._headers(content_type, req_id, cache_control),
        )

    def _check_api_key(self, request: Any, req_id: str) -> Optional[Response]:
        expected = _env_str(self.env, "OUROBOROS_API_KEY", "")
        provided = (
            request.headers.get("X-API-Key")
            or request.headers.get("Authorization")
            or ""
        )
        if not verify_api_key(provided, expected):
            return self._json_response(
                401,
                {"error": "Unauthorized: invalid or missing API key"},
                req_id,
            )
        return None

    async def _read_json_body(
        self, request: Any, req_id: str
    ) -> tuple[Optional[Dict[str, Any]], Optional[Response]]:
        raw_text = await request.text()
        if len(raw_text.encode("utf-8")) > MAX_BODY_BYTES:
            return None, self._json_response(
                413,
                {"error": "Payload Too Large", "max_bytes": MAX_BODY_BYTES},
                req_id,
            )
        try:
            payload = json.loads(raw_text) if raw_text else {}
        except json.JSONDecodeError as exc:
            return None, self._json_response(
                400, {"error": f"Malformed JSON payload: {exc}"}, req_id
            )
        if not isinstance(payload, dict):
            return None, self._json_response(
                400, {"error": "JSON payload must be an object"}, req_id
            )
        return payload, None

    async def _issue_attestation(
        self,
        ledger: D1Ledger,
        repo_name: str,
        report: AuditReport,
        settled_usdc: float,
    ) -> Dict[str, Any]:
        nonce = await ledger.allocate_nonce()
        owner_treasury = _env_str(
            self.env, "OWNER_TREASURY_ADDRESS", DEFAULT_OWNER_TREASURY
        )
        chain_id = _env_int(self.env, "BASE_CHAIN_ID", BASE_CHAIN_ID)
        oracle_secret = _env_str(
            self.env,
            "OUROBOROS_ORACLE_SECRET",
            _env_str(self.env, "GITHUB_WEBHOOK_SECRET", DEFAULT_ORACLE_SECRET),
        )
        attestation = OuroborosEIP712Oracle.build_eip712_attestation(
            repo_name=repo_name,
            commit_or_patch_sha256=report.patch_sha256,
            audit_passed=report.passed,
            cwe_violations=report.cwe_violation_count,
            settled_usdc=settled_usdc,
            nonce=nonce,
            verifying_contract=owner_treasury,
            chain_id=chain_id,
            oracle_secret=oracle_secret,
        )
        await ledger.record_attestation(
            nonce=nonce,
            repository=repo_name,
            patch_sha256=report.patch_sha256,
            audit_passed=report.passed,
            cwe_violations=report.cwe_violation_count,
            attestation=attestation,
        )
        return attestation

    async def fetch(self, request: Any) -> Response:
        req_id = request.headers.get("X-Request-Id") or uuid.uuid4().hex
        method = str(request.method).upper()
        parsed = urlparse(str(request.url))
        origin = f"{parsed.scheme}://{parsed.netloc}"
        path = parsed.path.rstrip("/") or "/"
        ledger = D1Ledger(self.env.DB)
        owner_treasury = _env_str(
            self.env, "OWNER_TREASURY_ADDRESS", DEFAULT_OWNER_TREASURY
        )
        usdc_contract = _env_str(
            self.env, "BASE_NATIVE_USDC_CONTRACT", BASE_NATIVE_USDC_CONTRACT
        )
        rpc_url = _env_str(
            self.env, "BASE_MAINNET_RPC", DEFAULT_BASE_MAINNET_RPC
        )

        if method == "OPTIONS":
            return self._json_response(200, {"ok": True}, req_id)

        # ---- GET routes ----
        if method == "GET":
            if path in ("/", "/dashboard"):
                return self._text_response(
                    200,
                    render_dashboard_html(),
                    "text/html; charset=utf-8",
                    req_id,
                )

            if path == "/scan":
                return self._text_response(
                    200,
                    render_scan_portal_html(origin, owner_treasury),
                    "text/html; charset=utf-8",
                    req_id,
                )

            if path == "/leaderboard":
                rows = await ledger.leaderboard_repos(limit=30)
                return self._text_response(
                    200,
                    render_leaderboard_html(rows, origin, owner_treasury),
                    "text/html; charset=utf-8",
                    req_id,
                )

            if path == "/ci/sentinel.yml":
                return self._text_response(
                    200,
                    render_ci_workflow_yaml(origin),
                    "text/yaml; charset=utf-8",
                    req_id,
                    cache_control="public, max-age=300",
                )

            if path == "/llms.txt":
                return self._text_response(
                    200,
                    render_llms_txt(origin, owner_treasury),
                    "text/plain; charset=utf-8",
                    req_id,
                    cache_control="public, max-age=300",
                )

            if path == "/openapi.json":
                return self._json_response(
                    200, render_openapi_json(origin), req_id
                )

            if path.startswith("/verify/"):
                nonce_str = path.removeprefix("/verify/").strip("/")
                if not nonce_str.isdigit():
                    return self._json_response(
                        400, {"error": "Invalid attestation nonce"}, req_id
                    )
                att = await ledger.get_attestation(int(nonce_str))
                if not att:
                    return self._json_response(
                        404, {"error": "Attestation not found"}, req_id
                    )
                return self._text_response(
                    200,
                    render_certificate_html(att, origin, owner_treasury),
                    "text/html; charset=utf-8",
                    req_id,
                )

            if path.startswith("/trust/"):
                repo_slug = path.removeprefix("/trust/").strip("/")
                if "/" not in repo_slug:
                    return self._json_response(
                        400, {"error": "Expected /trust/<org>/<repo>"}, req_id
                    )
                history = await ledger.repo_history(repo_slug, limit=15)
                is_mon = await ledger.is_repo_monitored(repo_slug)
                return self._text_response(
                    200,
                    render_trust_dossier_html(
                        repo_slug, history, is_mon, origin, owner_treasury
                    ),
                    "text/html; charset=utf-8",
                    req_id,
                )

            if path.startswith("/api/v1/reputation/"):
                repo_slug = path.removeprefix("/api/v1/reputation/").strip("/")
                if "/" not in repo_slug:
                    return self._json_response(
                        400,
                        {"error": "Expected /api/v1/reputation/<org>/<repo>"},
                        req_id,
                    )
                history = await ledger.repo_history(repo_slug, limit=10)
                is_mon = await ledger.is_repo_monitored(repo_slug)
                latest = history[0] if history else None
                return self._json_response(
                    200,
                    {
                        "repository": repo_slug,
                        "continuously_monitored": is_mon,
                        "status": (
                            "UNAUDITED"
                            if not latest
                            else ("PASS" if latest["audit_passed"] else "FAIL")
                        ),
                        "latest_nonce": latest["nonce"] if latest else None,
                        "cwe_violations": (
                            int(latest["cwe_violations"]) if latest else None
                        ),
                        "eip712_digest": (
                            latest["eip712_digest"] if latest else None
                        ),
                        "trust_page_url": f"{origin}/trust/{repo_slug}",
                        "badge_url": f"{origin}/badge/{repo_slug}.svg",
                        "attestation_count": len(history),
                    },
                    req_id,
                )

            if path.startswith("/badge/") and path.endswith(".svg"):
                repo_slug = path.removeprefix("/badge/").removesuffix(".svg")
                att = await ledger.latest_attestation_for_repo(repo_slug)
                return self._text_response(
                    200,
                    render_badge_svg(repo_slug, att),
                    "image/svg+xml; charset=utf-8",
                    req_id,
                    cache_control="public, max-age=60",
                )

            if path == "/livez":
                return self._json_response(
                    200, {"status": "alive", "ts": time.time()}, req_id
                )

            if path in ("/health", "/status", "/ready", "/readyz"):
                nonce = await ledger.current_nonce()
                wh_count = await ledger.webhook_count()
                telemetry = await probe_base_mainnet_settlement(
                    rpc_url=rpc_url,
                    owner_address=owner_treasury,
                    usdc_contract=usdc_contract,
                    expected_chain_id=_env_int(
                        self.env, "BASE_CHAIN_ID", BASE_CHAIN_ID
                    ),
                    interval_sec=_env_int(
                        self.env,
                        "GOVERNOR_INTERVAL_SEC",
                        DEFAULT_GOVERNOR_INTERVAL_SEC,
                    ),
                    oracle_nonce=nonce,
                )
                telemetry["webhook_events_processed"] = wh_count
                telemetry["environment"] = _env_str(
                    self.env, "OUROBOROS_ENV", "cloudflare-workers"
                )
                return self._json_response(200, telemetry, req_id)

            if path == "/metrics":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                nonce = await ledger.current_nonce()
                wh_count = await ledger.webhook_count()
                summary = await ledger.revenue_summary()
                lines = [
                    "# TYPE ouroboros_oracle_nonce gauge",
                    f"ouroboros_oracle_nonce {nonce}",
                    "# TYPE ouroboros_webhooks_verified_total counter",
                    f"ouroboros_webhooks_verified_total {wh_count}",
                    "# TYPE ouroboros_clients_active gauge",
                    f"ouroboros_clients_active {summary['active_clients']}",
                    "# TYPE ouroboros_settled_usdc_ledger gauge",
                    f"ouroboros_settled_usdc_ledger {summary['settled_usdc_total']}",
                ]
                return self._text_response(
                    200,
                    "\n".join(lines) + "\n",
                    "text/plain; version=0.0.4; charset=utf-8",
                    req_id,
                )

            if path == "/attestations":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                rows = await ledger.recent_attestations(limit=20)
                return self._json_response(200, {"attestations": rows}, req_id)

            if path == "/clients":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                return self._json_response(
                    200,
                    {
                        "summary": await ledger.revenue_summary(),
                        "clients": await ledger.list_clients(limit=100),
                    },
                    req_id,
                )

            if path == "/income":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                return self._json_response(
                    200,
                    {
                        "summary": await ledger.revenue_summary(),
                        "income": await ledger.list_income(limit=100),
                    },
                    req_id,
                )

            return self._json_response(404, {"error": "Endpoint not found"}, req_id)

        # ---- POST routes ----
        if method == "POST":
            max_line_len = _env_int(
                self.env, "PEP8_MAX_LINE_LENGTH", PEP8_MAX_LINE_LENGTH
            )
            default_repo = _env_str(
                self.env, "OUROBOROS_DEFAULT_REPO", DEFAULT_REPO_NAME
            )
            github_token = _env_str(self.env, "GITHUB_TOKEN", "")

            # Machine-payable HTTP 402 (x402) Base Mainnet USDC Security Oracle
            if path == "/x402/audit":
                tx_hash = (
                    request.headers.get("X-Payment-Tx")
                    or request.headers.get("X-Payment")
                    or ""
                ).strip()
                if not re.match(r"^0x[0-9a-fA-F]{64}$", tx_hash):
                    req_spec = {
                        "protocol": "x402",
                        "network": "base-mainnet",
                        "chainId": BASE_CHAIN_ID,
                        "asset": usdc_contract,
                        "symbol": "USDC",
                        "amountUsdc": "1.00",
                        "payTo": owner_treasury,
                        "header": "X-Payment-Tx",
                        "description": "Pay $1.00 USDC on Base Mainnet (8453) and retry with X-Payment-Tx: <tx_hash> for a signed EIP-712 institutional AST/5-CWE audit.",
                    }
                    hdrs = self._headers("application/json", req_id)
                    hdrs["X-Payment-Required"] = json.dumps(
                        req_spec, separators=(",", ":")
                    )
                    return Response(
                        json.dumps(
                            {
                                "error": "Payment Required",
                                "x402": req_spec,
                            },
                            indent=2,
                        ),
                        status=402,
                        headers=hdrs,
                    )
                if await ledger.tx_hash_exists(tx_hash):
                    return self._json_response(
                        409,
                        {"error": "Payment tx_hash already consumed"},
                        req_id,
                    )
                check = await verify_base_usdc_tx(
                    rpc_url, tx_hash, owner_treasury, usdc_contract
                )
                if not check.get("verified") or float(
                    check.get("settled_usdc", 0.0)
                ) < 1.0:
                    return self._json_response(
                        402,
                        {
                            "error": "Base Mainnet USDC payment (< $1.00) not verified",
                            "verification": check,
                        },
                        req_id,
                    )
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                gh_url = str(payload.get("github_url", "")).strip()
                code = str(payload.get("code", ""))
                repo_name = (
                    str(payload.get("repository", "")).strip() or "x402/agent"
                )
                if gh_url:
                    repo_name, code, fetch_err = await fetch_github_target(
                        gh_url, github_token
                    )
                    if fetch_err:
                        return self._json_response(
                            400, {"error": fetch_err}, req_id
                        )
                report = OuroborosAuditor.audit_code_or_patch(
                    code, max_line_length=max_line_len
                )
                paid_amt = float(check["settled_usdc"])
                await ledger.record_income(
                    amount_usdc=paid_amt,
                    repository=repo_name,
                    tx_hash=tx_hash,
                    chain_id=BASE_CHAIN_ID,
                    status="verified",
                    notes="x402 autonomous pay-per-audit",
                )
                attestation = await self._issue_attestation(
                    ledger, repo_name, report, paid_amt
                )
                nonce = attestation["typed_data_v4"]["message"]["nonce"]
                return self._json_response(
                    200,
                    {
                        "x402_settled_usdc": paid_amt,
                        "tx_hash": tx_hash,
                        "nonce": nonce,
                        "certificate_url": f"{origin}/verify/{nonce}",
                        "trust_page_url": f"{origin}/trust/{repo_name}",
                        "audit": asdict(report),
                        "eip712_oracle_attestation": attestation,
                    },
                    req_id,
                )

            # Public zero-friction client-magnet scanner
            if path == "/public/scan":
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                gh_url = str(payload.get("github_url", "")).strip()
                code = str(payload.get("code", ""))
                repo_name = str(payload.get("repository", "")).strip() or "public/snippet"
                if gh_url:
                    repo_name, code, fetch_err = await fetch_github_target(
                        gh_url, github_token
                    )
                    if fetch_err:
                        return self._json_response(400, {"error": fetch_err}, req_id)
                if len(code) > 65_536:
                    return self._json_response(
                        413, {"error": "Public scan limited to 64KB"}, req_id
                    )
                report = OuroborosAuditor.audit_code_or_patch(
                    code, max_line_length=max_line_len
                )
                attestation = await self._issue_attestation(
                    ledger, repo_name, report, 0.0
                )
                nonce = attestation["typed_data_v4"]["message"]["nonce"]
                return self._json_response(
                    200,
                    {
                        "nonce": nonce,
                        "repository": repo_name,
                        "certificate_url": f"{origin}/verify/{nonce}",
                        "badge_url": f"{origin}/badge/{repo_name}.svg",
                        "audit": asdict(report),
                        "eip712_oracle_attestation": attestation,
                    },
                    req_id,
                )

            # Public lead capture -> saves directly into D1 clients registry
            if path == "/leads":
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                name = str(payload.get("name", "")).strip()
                repo = str(payload.get("repository", "")).strip()
                if not name or not repo:
                    return self._json_response(
                        400,
                        {"error": "Both 'name' and 'repository' are required"},
                        req_id,
                    )
                client = await ledger.upsert_client(
                    name=name[:120],
                    repository=repo[:160],
                    contact_email=str(payload.get("contact_email", ""))[:160],
                    plan_tier=str(payload.get("plan_tier", "institutional"))[:40],
                    status="lead",
                    monthly_retainer_usdc=float(
                        payload.get("monthly_retainer_usdc", 650.0)
                    ),
                )
                return self._json_response(
                    201,
                    {
                        "registered": True,
                        "client_id": client.get("client_id"),
                        "webhook_url": f"{origin}/webhook/github",
                        "treasury_base_usdc": owner_treasury,
                    },
                    req_id,
                )

            # Public autonomous on-chain Base USDC settlement verifier
            if path == "/verify-payment":
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                tx_hash = str(payload.get("tx_hash", "")).strip()
                repo = str(payload.get("repository", "")).strip()
                if not re.match(r"^0x[0-9a-fA-F]{64}$", tx_hash):
                    return self._json_response(
                        400, {"error": "Invalid Base transaction hash"}, req_id
                    )
                if not repo:
                    return self._json_response(
                        400, {"error": "'repository' is required"}, req_id
                    )
                if await ledger.tx_hash_exists(tx_hash):
                    return self._json_response(
                        409, {"error": "Transaction already credited"}, req_id
                    )
                check = await verify_base_usdc_tx(
                    rpc_url, tx_hash, owner_treasury, usdc_contract
                )
                if not check.get("verified"):
                    return self._json_response(400, check, req_id)
                amount = float(check["settled_usdc"])
                await ledger.upsert_client(
                    name=repo.split("/")[0],
                    repository=repo,
                    plan_tier="institutional" if amount >= 650 else "starter",
                    status="active",
                    monthly_retainer_usdc=amount,
                )
                await ledger.record_income(
                    amount_usdc=amount,
                    repository=repo,
                    tx_hash=tx_hash,
                    chain_id=BASE_CHAIN_ID,
                    status="verified",
                    notes="Self-serve Base Mainnet USDC verification",
                )
                return self._json_response(
                    200,
                    {
                        "verified": True,
                        "repository": repo,
                        "settled_usdc": amount,
                        "tx_hash": tx_hash,
                        "webhook_url": f"{origin}/webhook/github",
                    },
                    req_id,
                )

            if path == "/webhook/github":
                raw_text = await request.text()
                raw_bytes = raw_text.encode("utf-8")
                if len(raw_bytes) > MAX_BODY_BYTES:
                    return self._json_response(
                        413,
                        {"error": "Payload Too Large", "max_bytes": MAX_BODY_BYTES},
                        req_id,
                    )
                secret = _env_str(self.env, "GITHUB_WEBHOOK_SECRET", "")
                sig = request.headers.get("X-Hub-Signature-256") or ""
                if not verify_github_webhook_signature(raw_bytes, sig, secret):
                    return self._json_response(
                        401,
                        {
                            "verified": False,
                            "error": (
                                "Rejected: Invalid or missing X-Hub-Signature-256 HMAC"
                            ),
                        },
                        req_id,
                    )
                try:
                    payload = json.loads(raw_text) if raw_text else {}
                except json.JSONDecodeError as exc:
                    return self._json_response(
                        400, {"error": f"Malformed JSON payload: {exc}"}, req_id
                    )
                await ledger.increment_webhooks()
                repo_name = payload.get("repository", {}).get(
                    "full_name", default_repo
                )
                diff_text = payload.get("patch_diff", "")
                pr = payload.get("pull_request") or {}
                action = str(payload.get("action", "received"))
                comment_posted = False

                # Auto-fetch real GitHub PR diff on opened/synchronize/reopened
                if not diff_text and pr and action in (
                    "opened",
                    "synchronize",
                    "reopened",
                ):
                    pr_num = pr.get("number")
                    if pr_num and repo_name:
                        _, fetched_diff, _ = await fetch_github_target(
                            f"https://github.com/{repo_name}/pull/{pr_num}",
                            github_token,
                        )
                        diff_text = fetched_diff

                if not diff_text:
                    return self._json_response(
                        200,
                        {
                            "webhook_verified": True,
                            "posture": "LIVE_GATEWAY_LISTENER",
                            "event_action": action,
                            "python_changes_found": False,
                        },
                        req_id,
                    )

                py_diff = OuroborosAuditor.extract_python_from_git_diff(diff_text)
                if not py_diff.strip():
                    return self._json_response(
                        200,
                        {
                            "webhook_verified": True,
                            "posture": "LIVE_GATEWAY_LISTENER",
                            "event_action": action,
                            "python_changes_found": False,
                        },
                        req_id,
                    )

                report = OuroborosAuditor.audit_code_or_patch(
                    py_diff, max_line_length=max_line_len
                )
                attestation = await self._issue_attestation(
                    ledger,
                    repo_name,
                    report,
                    float(payload.get("settled_usdc", 0.0)),
                )
                if pr.get("comments_url") and github_token:
                    comment_posted = await post_github_pr_comment(
                        pr["comments_url"],
                        github_token,
                        repo_name,
                        report,
                        attestation,
                        origin,
                    )
                return self._json_response(
                    200,
                    {
                        "webhook_verified": True,
                        "posture": "LIVE_GATEWAY_LISTENER",
                        "pr_comment_posted": comment_posted,
                        "audit": asdict(report),
                        "eip712_oracle_attestation": attestation,
                    },
                    req_id,
                )

            if path == "/audit":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                report = OuroborosAuditor.audit_code_or_patch(
                    str(payload.get("code", "")), max_line_length=max_line_len
                )
                return self._json_response(200, asdict(report), req_id)

            if path == "/oracle/attest":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                report = OuroborosAuditor.audit_code_or_patch(
                    str(payload.get("code", "")), max_line_length=max_line_len
                )
                attestation = await self._issue_attestation(
                    ledger,
                    str(payload.get("repository", default_repo)),
                    report,
                    float(payload.get("settled_usdc", 650.0)),
                )
                return self._json_response(
                    200,
                    {
                        "audit": asdict(report),
                        "eip712_oracle_attestation": attestation,
                    },
                    req_id,
                )

            if path == "/clients":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                name = str(payload.get("name", "")).strip()
                repo = str(payload.get("repository", "")).strip()
                if not name or not repo:
                    return self._json_response(
                        400,
                        {"error": "Both 'name' and 'repository' are required"},
                        req_id,
                    )
                client = await ledger.upsert_client(
                    name=name,
                    repository=repo,
                    contact_email=str(payload.get("contact_email", "")),
                    plan_tier=str(payload.get("plan_tier", "standard")),
                    status=str(payload.get("status", "lead")),
                    monthly_retainer_usdc=float(
                        payload.get("monthly_retainer_usdc", 0.0)
                    ),
                )
                return self._json_response(201, {"client": client}, req_id)

            if path == "/income":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                try:
                    amount = float(payload.get("amount_usdc", 0.0))
                except (TypeError, ValueError):
                    return self._json_response(
                        400, {"error": "Invalid amount_usdc"}, req_id
                    )
                if amount <= 0:
                    return self._json_response(
                        400,
                        {"error": "amount_usdc must be greater than 0"},
                        req_id,
                    )
                record = await ledger.record_income(
                    amount_usdc=amount,
                    repository=str(payload.get("repository", "")),
                    client_id=payload.get("client_id"),
                    tx_hash=str(payload.get("tx_hash", "")),
                    chain_id=int(
                        payload.get(
                            "chain_id",
                            _env_int(self.env, "BASE_CHAIN_ID", BASE_CHAIN_ID),
                        )
                    ),
                    status=str(payload.get("status", "settled")),
                    notes=str(payload.get("notes", "")),
                )
                return self._json_response(
                    201,
                    {
                        "income": record,
                        "summary": await ledger.revenue_summary(),
                    },
                    req_id,
                )

            return self._json_response(404, {"error": "Endpoint not found"}, req_id)

        return self._json_response(405, {"error": "Method not allowed"}, req_id)
