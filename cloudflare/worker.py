"""Cloudflare Python Worker entrypoint for Ouroboros Sentinel v2.2."""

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
    PUBLIC_AUTH_EXEMPT = {
        "login", "register", "signup", "token", "refresh_token",
        "health", "livez", "readyz", "webhook",
    }
    SQL_KEYWORDS = ("SELECT ", "INSERT ", "UPDATE ", "DELETE ", "DROP ")
    SECRET_PREFIXES = ("sk-proj-", "ghp_", "AKIA")
    KEY_VAR_NAMES = ("private_key", "priv_key", "mnemonic")
    PATH_ARG_NAMES = ("path", "file_path", "filepath", "filename", "target_path")
    PATH_GUARDS = ("resolve", "commonpath", "is_relative_to", "realpath", "abspath")
    SSRF_SINKS = ("requests.get", "requests.post", "requests.request", "httpx.get", "httpx.post", "urllib.request.urlopen")
    SSRF_GUARDS = ("allowlist", "allowed_hosts", "urlparse", "ipaddress", "is_private")
    POISON_PATTERNS = (
        "ignore previous", "ignore all previous", "<important>",
        "exfiltrate", "~/.ssh", "send to http",
        "disregard instructions", "do not tell the user",
    )

    @classmethod
    def extract_python_from_git_diff(cls, diff_text: str) -> str:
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

        max_len = max((len(l) for l in clean_source.splitlines()), default=0)
        if cls._looks_like_ts_js(clean_source):
            return cls._audit_ts_js(clean_source, patch_sha, max_len, True, findings)

        pep8_ok = True
        for idx, line in enumerate(clean_source.splitlines(), start=1):
            line_len = len(line)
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

        protected_routers = cls._find_protected_routers(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cls._inspect_function_node(node, findings, protected_routers)
            elif isinstance(node, ast.Call):
                cls._inspect_dangerous_call(node, findings)
                cls._inspect_sql_injection(node, findings)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                cls._inspect_hardcoded_secret(node, findings)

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
    def _looks_like_ts_js(cls, src: str) -> bool:
        ts_markers = (
            "const ", "let ", "export default", "export async function",
            "export function", "interface ", "=> {", "server.tool(",
            "require(", "import {", "from '@modelcontextprotocol",
        )
        return any(m in src for m in ts_markers)

    @classmethod
    def _audit_ts_js(
        cls,
        src: str,
        patch_sha: str,
        max_len: int,
        pep8_ok: bool,
        findings: List[AuditFinding],
    ) -> AuditReport:
        lines = src.splitlines()
        lower_src = src.lower()
        # MCP-POISON in TS/JS tool descriptions
        for idx, line in enumerate(lines, start=1):
            ll = line.lower()
            if any(p in ll for p in cls.POISON_PATTERNS):
                findings.append(AuditFinding("MCP-POISON", "CRITICAL", idx, "ts_mcp_tool", "MCP Tool Poisoning (MCP-POISON): hidden prompt-injection or exfiltration directive detected.", "Strip imperative instructions from MCP tool descriptions and pin the manifest hash."))
                break
        # CWE-798 hardcoded secrets / 64-hex private keys
        for idx, line in enumerate(lines, start=1):
            if any(p in line for p in cls.SECRET_PREFIXES) or (any(k in line.lower() for k in cls.KEY_VAR_NAMES) and re.search(r"0x[0-9a-fA-F]{64}", line)):
                findings.append(AuditFinding("CWE-798", "CRITICAL", idx, "hardcoded_secret", "Hardcoded Credentials (CWE-798): secret or EVM private key literal in TS/JS source.", "Move secrets to process.env or encrypted Worker secrets."))
                break
        # CWE-94 eval / new Function
        for idx, line in enumerate(lines, start=1):
            if re.search(r"\b(eval\s*\(|new\s+Function\s*\()", line):
                findings.append(AuditFinding("CWE-94", "CRITICAL", idx, "eval", "Code Injection (CWE-94): dynamic eval()/new Function() in TS/JS.", "Eliminate eval/new Function and use structured JSON parsing."))
                break
        # CWE-78 command injection (ignores RegExp.exec and non-child_process strings)
        imports_cp = "child_process" in src
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            is_exec_sink = (
                bool(re.search(r"\bexecSync\s*\(", line))
                or bool(re.search(r"\bchild_process\.exec\s*\(", line))
                or (imports_cp and bool(re.search(r"(?<![.\w/-])\bexec\s*\(", line)))
                or (("spawn(" in line or "spawnSync(" in line) and "shell: true" in line)
            )
            if is_exec_sink:
                findings.append(AuditFinding("CWE-78", "HIGH", idx, "child_process", "OS Command Injection (CWE-78): shell command execution in TS/JS MCP server.", "Use execFileSync/spawn with explicit argv arrays and shell: false."))
                break
        # CWE-22 path traversal
        if not any(g in src for g in ("path.resolve", "startsWith(", "realpathSync", "realpath(")):
            for idx, line in enumerate(lines, start=1):
                if re.search(r"\b(readFileSync|readFile|writeFileSync|writeFile)\s*\(", line):
                    findings.append(AuditFinding("CWE-22", "HIGH", idx, "fs", "Path Traversal (CWE-22): filesystem access lacks path.resolve()/containment check.", "Resolve paths with path.resolve(base, input) and verify .startsWith(base)."))
                    break
        # CWE-918 SSRF
        if not any(g in lower_src for g in ("allowed_hosts", "allowlist", "new url(")):
            for idx, line in enumerate(lines, start=1):
                if re.search(r"\b(fetch|axios\.get|axios\.post)\s*\(\s*[a-zA-Z_$]", line):
                    findings.append(AuditFinding("CWE-918", "HIGH", idx, "fetch", "SSRF (CWE-918): dynamic URL passed to fetch/axios without URL host allowlist.", "Validate URLs with new URL() and enforce an explicit host allowlist."))
                    break
        has_blockers = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
        score, grade = _compute_grade(True, findings)
        return AuditReport(
            passed=(not has_blockers),
            ast_valid=True,
            pep8_compliant=True,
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
                )
            )
            return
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
    def _inspect_sql_injection(
        cls, call_node: ast.Call, findings: List[AuditFinding]
    ) -> None:
        if not isinstance(call_node.func, ast.Attribute):
            return
        if call_node.func.attr not in ("execute", "executemany"):
            return
        if not call_node.args:
            return
        arg0 = call_node.args[0]
        if isinstance(arg0, (ast.JoinedStr, ast.BinOp)):
            src = ast.unparse(arg0).upper()
            if any(kw in src for kw in cls.SQL_KEYWORDS):
                findings.append(
                    AuditFinding(
                        cwe_id="CWE-89",
                        severity="HIGH",
                        lineno=getattr(call_node, "lineno", 1),
                        symbol=call_node.func.attr,
                        message=(
                            "SQL Injection (CWE-89): dynamic string interpolation "
                            "passed to SQL execute()."
                        ),
                        remediation="Use parameterized SQL queries (e.g. cursor.execute('SELECT ... WHERE id = ?', (val,))).",
                    )
                )

    @classmethod
    def _inspect_hardcoded_secret(
        cls, assign_node: ast.Assign | ast.AnnAssign, findings: List[AuditFinding]
    ) -> None:
        val = assign_node.value
        if not isinstance(val, ast.Constant) or not isinstance(val.value, str):
            return
        s = val.value.strip()
        lineno = getattr(assign_node, "lineno", 1)
        if any(s.startswith(p) for p in cls.SECRET_PREFIXES):
            findings.append(
                AuditFinding(
                    cwe_id="CWE-798",
                    severity="CRITICAL",
                    lineno=lineno,
                    symbol="hardcoded_secret",
                    message="Hardcoded Credentials (CWE-798): API secret literal detected in source.",
                    remediation="Load secrets from environment variables or Cloudflare Worker Secrets.",
                )
            )
            return
        targets = (
            assign_node.targets
            if isinstance(assign_node, ast.Assign)
            else [assign_node.target]
        )
        t_names = " ".join(ast.unparse(t).lower() for t in targets)
        if any(k in t_names for k in cls.KEY_VAR_NAMES):
            clean_hex = s.removeprefix("0x")
            if len(clean_hex) == 64 and all(c in "0123456789abcdefABCDEF" for c in clean_hex):
                findings.append(
                    AuditFinding(
                        cwe_id="CWE-798",
                        severity="CRITICAL",
                        lineno=lineno,
                        symbol=t_names[:40],
                        message="Hardcoded Private Key (CWE-798): 64-hex EVM private key literal detected.",
                        remediation="Move private keys to KMS/hardware signer or encrypted secrets immediately.",
                    )
                )

    ROUTER_AUTH_KEYWORDS = (
        "auth", "verify", "token", "bearer", "jwt",
        "oauth", "api_key", "security", "session", "permission", "guard",
    )

    @classmethod
    def _has_router_auth_deps(cls, call_node: ast.Call) -> bool:
        for kw in call_node.keywords:
            if kw.arg != "dependencies":
                continue
            dep_str = ast.unparse(kw.value)
            if "Depends" not in dep_str and "Security" not in dep_str:
                continue
            low = dep_str.lower()
            if any(tok in dep_str for tok in cls.AUTH_IDENTIFIERS) or any(
                k in low for k in cls.ROUTER_AUTH_KEYWORDS
            ):
                return True
        return False

    @classmethod
    def _find_protected_routers(cls, tree: ast.AST) -> set[str]:
        protected: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                val = node.value
                if not isinstance(val, ast.Call):
                    continue
                fn_name = ast.unparse(val.func).rsplit(".", 1)[-1]
                if fn_name in ("APIRouter", "FastAPI") and cls._has_router_auth_deps(val):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for tgt in targets:
                        if isinstance(tgt, ast.Name):
                            protected.add(tgt.id)
            elif isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "include_router"
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                    and cls._has_router_auth_deps(node)
                ):
                    protected.add(node.args[0].id)
        return protected

    @classmethod
    def _inspect_function_node(
        cls,
        fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
        findings: List[AuditFinding],
        protected_routers: Optional[set[str]] = None,
    ) -> None:
        decorator_source = " ".join(ast.unparse(d) for d in fn_node.decorator_list)
        body_source = ast.unparse(fn_node)
        arg_names = {arg.arg for arg in fn_node.args.args}

        has_auth_guard = any(
            tok in decorator_source or tok in body_source
            for tok in cls.AUTH_IDENTIFIERS
        )
        if not has_auth_guard and protected_routers:
            has_auth_guard = any(
                isinstance(dec, ast.Call)
                and isinstance(dec.func, ast.Attribute)
                and isinstance(dec.func.value, ast.Name)
                and dec.func.value.id in protected_routers
                for dec in fn_node.decorator_list
            )

        is_mutating_route = any(
            f".{m}(" in decorator_source.lower() for m in cls.MUTATING_HTTP_METHODS
        ) or fn_node.name.startswith(
            ("delete_", "transfer_", "withdraw_", "update_")
        )

        # MCP-POISON: Indirect prompt injection hidden in tool docstrings
        doc = (ast.get_docstring(fn_node) or "").lower()
        if doc and any(p in doc for p in cls.POISON_PATTERNS):
            findings.append(
                AuditFinding(
                    cwe_id="MCP-POISON",
                    severity="CRITICAL",
                    lineno=fn_node.lineno,
                    symbol=fn_node.name,
                    message=f"MCP Tool Poisoning (MCP-POISON) in '{fn_node.name}': hidden prompt-injection or exfiltration directive detected in docstring.",
                    remediation="Strip imperative/exfiltration instructions from tool docstrings and pin the tool manifest hash.",
                )
            )

        # CWE-22: Path Traversal on file/path arguments
        path_args = {a for a in arg_names if a in cls.PATH_ARG_NAMES or a.endswith(("_path", "_file"))}
        if path_args and not any(g in body_source for g in cls.PATH_GUARDS):
            for sub in ast.walk(fn_node):
                if isinstance(sub, ast.Call):
                    c_fn = ast.unparse(sub.func)
                    if c_fn in ("open", "Path", "os.path.join"):
                        findings.append(
                            AuditFinding(
                                cwe_id="CWE-22",
                                severity="HIGH",
                                lineno=getattr(sub, "lineno", fn_node.lineno),
                                symbol=fn_node.name,
                                message=f"Path Traversal (CWE-22) in '{fn_node.name}': file operation on {sorted(path_args)} lacks .resolve()/containment check.",
                                remediation="Resolve paths with Path(base, name).resolve() and verify .is_relative_to(base).",
                            )
                        )
                        break

        # CWE-918: SSRF on dynamic outbound HTTP requests
        if not any(g in body_source for g in cls.SSRF_GUARDS):
            for sub in ast.walk(fn_node):
                if isinstance(sub, ast.Call):
                    c_fn = ast.unparse(sub.func)
                    if c_fn in cls.SSRF_SINKS and sub.args and not isinstance(sub.args[0], ast.Constant):
                        findings.append(
                            AuditFinding(
                                cwe_id="CWE-918",
                                severity="HIGH",
                                lineno=getattr(sub, "lineno", fn_node.lineno),
                                symbol=c_fn,
                                message=f"SSRF (CWE-918) in '{fn_node.name}': dynamic URL passed to '{c_fn}()' without host/IP allowlist validation.",
                                remediation="Validate URL scheme/host with urlparse() and block private/loopback IP ranges via ipaddress.",
                            )
                        )
                        break

        if is_mutating_route and not has_auth_guard and fn_node.name.lower() not in cls.PUBLIC_AUTH_EXEMPT:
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


class OuroborosEIP712Oracle:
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
        r"^https://github\.com/([^/]+/[^/]+)/blob/([^/]+)/(.*\.(?:py|ts|tsx|js|mjs))$", u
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


class D1Ledger:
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

    async def pin_or_verify_manifest(
        self, repository: str, manifest_sha256: str, eip712_digest: str
    ) -> Dict[str, Any]:
        now = time.time()
        existing = _to_py(
            await self.db.prepare(
                "SELECT repository, manifest_sha256, eip712_digest, pinned_at "
                "FROM mcp_manifest_pins WHERE lower(repository) = lower(?)"
            ).bind(repository).first()
        )
        if not existing:
            await self.db.prepare(
                "INSERT INTO mcp_manifest_pins "
                "(repository, manifest_sha256, eip712_digest, pinned_at, last_verified_at) "
                "VALUES (?, ?, ?, ?, ?)"
            ).bind(repository, manifest_sha256, eip712_digest, now, now).run()
            return {
                "status": "PINNED",
                "drift_detected": False,
                "repository": repository,
                "manifest_sha256": manifest_sha256,
                "eip712_digest": eip712_digest,
            }
        prev_hash = str(existing["manifest_sha256"])
        if prev_hash != manifest_sha256:
            return {
                "status": "RUG_PULL_DRIFT_DETECTED",
                "drift_detected": True,
                "repository": repository,
                "expected_manifest_sha256": prev_hash,
                "observed_manifest_sha256": manifest_sha256,
                "pinned_eip712_digest": existing["eip712_digest"],
                "action": "BLOCK_EXECUTION",
            }
        await self.db.prepare(
            "UPDATE mcp_manifest_pins SET last_verified_at = ? WHERE lower(repository) = lower(?)"
        ).bind(now, repository).run()
        return {
            "status": "VERIFIED_UNCHANGED",
            "drift_detected": False,
            "repository": repository,
            "manifest_sha256": manifest_sha256,
            "eip712_digest": existing["eip712_digest"],
        }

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
        "          PR_URL: $" + "{{ github.event.pull_request.html_url }}\n"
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
        f"- POST {origin}/x402/audit — Machine-payable HTTP 402 (x402) Security Oracle ($1.00 Base USDC/audit via X-Payment-Tx)\n"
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
                    "summary": "Audit Python code or a public GitHub PR/file URL and issue an EIP-712 certificate"
                }
            },
            "/verify-payment": {
                "post": {
                    "summary": "Verify a Base Mainnet (8453) USDC Transfer receipt and auto-activate a repository"
                }
            },
            "/health": {
                "get": {"summary": "Live Base Mainnet (8453) RPC & treasury telemetry"}
            },
        },
    }


def render_scan_portal_html(origin: str, treasury: str) -> str:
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
      <div style="display:flex;gap:14px;font-size:.84rem;"><a href="/leaderboard">Hall of Proof &rarr;</a><a href="/ci/sentinel.yml">1-Line CI Action &rarr;</a><a href="/">Ops Console &rarr;</a></div>
    </div>
    <p>Paste any public GitHub Pull Request URL, Python file URL, or code snippet. Get a deterministic Python AST + CWE-862 (Missing Auth) + CWE-639 (IDOR) security verdict, an immutable EIP-712 cryptographic certificate, and a live README badge in under 1 second.</p>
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
      <div class="tier" style="border-color:var(--ok);">
        <div style="font-weight:700;">PR Fix Micro-Sprint</div>
        <div class="price">$99 <span style="font-size:.8rem;color:var(--muted);">one-time (Base USDC / PayPal)</span></div>
        <p style="font-size:.83rem;color:var(--muted);">1 targeted security fix PR, SARIF GitHub Action CI gate, live SVG README badge, and EIP-712 certificate in 24h.</p><div style="margin-top:10px;"><a href="https://paypal.me/medkhattab/99USD" target="_blank" style="display:inline-block;background:#22c55e;color:#04111d;padding:7px 12px;border-radius:8px;font-weight:700;font-size:.8rem;text-decoration:none;">Pay $99 via PayPal / Card &rarr;</a></div>
      </div>
      <div class="tier">
        <div style="font-weight:700;">Starter Guard</div>
        <div class="price">$290 <span style="font-size:.8rem;color:var(--muted);">USDC / mo</span></div>
        <p style="font-size:.83rem;color:var(--muted);">1 GitHub repo, automated PR diff audits + PR comments, live README badge, EIP-712 certificates.</p><div style="margin-top:10px;"><a href="https://paypal.me/medkhattab/290USD" target="_blank" style="display:inline-block;background:#0070ba;color:#fff;padding:7px 12px;border-radius:8px;font-weight:700;font-size:.8rem;text-decoration:none;">Pay $290 via PayPal / Card &rarr;</a></div>
      </div>
      <div class="tier" style="border-color:var(--accent);">
        <div style="font-weight:700;">Institutional Retainer</div>
        <div class="price">$650 <span style="font-size:.8rem;color:var(--muted);">USDC / mo</span></div>
        <p style="font-size:.83rem;color:var(--muted);">Up to 5 repos, CWE-862/639 gate + custom AST rules, dedicated API key, Base 8453 attestation ledger.</p><div style="margin-top:10px;"><a href="https://paypal.me/medkhattab/650USD" target="_blank" style="display:inline-block;background:#0070ba;color:#fff;padding:7px 12px;border-radius:8px;font-weight:700;font-size:.8rem;text-decoration:none;">Pay $650 via PayPal / Card &rarr;</a></div>
      </div>
      <div class="tier">
        <div style="font-weight:700;">48-Hour Hardening Sprint</div>
        <div class="price">$750 <span style="font-size:.8rem;color:var(--muted);">Base USDC or PayPal/Card</span></div>
        <p style="font-size:.83rem;color:var(--muted);">We open the fix PR for your CWE flaws, install the CI gate, pin your MCP manifest, and activate your A+ Trust Page.</p><div style="margin-top:10px;"><a href="https://paypal.me/medkhattab/750USD" target="_blank" style="display:inline-block;background:#0070ba;color:#fff;padding:7px 12px;border-radius:8px;font-weight:700;font-size:.8rem;text-decoration:none;">Pay $750 via PayPal / Card &rarr;</a></div>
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
        <option value="micro">PR Fix Micro-Sprint ($99 one-time)</option>
        <option value="starter">Starter Guard ($290 USDC/mo)</option>
        <option value="institutional" selected>Institutional Retainer ($650 USDC/mo)</option>
        <option value="sprint">48-Hour Hardening Sprint ($750 one-time)</option>
      </select>
      <button onclick="submitLead()">Request PayPal / Card Invoice or Custom Onboarding</button>
      <div id="leadMsg" style="margin-top:8px;font-size:.84rem;"></div>
    </div>
    <div class="card">
      <div class="label">3B. Instant 24/7 Self-Serve Activation (Base Mainnet USDC)</div>
      <p style="font-size:.82rem;color:var(--muted);margin-bottom:8px;">Send Circle Native USDC on <b>Base Mainnet (Chain ID 8453)</b> to the verified treasury below, then paste your tx hash for instant autonomous activation:</p>
      <div style="display:flex;gap:8px;align-items:center;margin-bottom:10px;"><div id="treasuryAddr" class="mono" style="flex:1;background:#070b12;padding:8px 10px;border-radius:8px;border:1px solid var(--border);">{html.escape(treasury)}</div><button type="button" class="sec" onclick="navigator.clipboard.writeText(document.getElementById('treasuryAddr').textContent);this.textContent='Copied!'">Copy</button></div>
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
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Ouroboros Sentinel v3.2 — Real-Time Telemetry Console</title>
<style>
:root{--bg:#070b12;--card:#101725;--card2:#0c121e;--border:#1d293d;--text:#e6edf7;--muted:#8b9bb4;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--accent:#38bdf8;--purple:#a78bfa;}
*{box-sizing:border-box;margin:0;padding:0;}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);padding:20px;line-height:1.5;}
.wrap{max-width:1240px;margin:0 auto;display:grid;gap:16px;}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;border-bottom:1px solid var(--border);padding-bottom:14px;}
h1{font-size:1.25rem;letter-spacing:.02em;display:flex;align-items:center;gap:10px;flex-wrap:wrap;}
.pill{font-size:.72rem;padding:4px 10px;border-radius:999px;font-weight:700;background:#162033;border:1px solid var(--border);display:inline-flex;align-items:center;gap:6px;}
.pill.ok{color:var(--ok);border-color:#14532d;background:#052e16;}
.pill.warn{color:var(--warn);border-color:#78350f;background:#451a03;}
.pill.bad{color:var(--bad);border-color:#7f1d1d;background:#450a0a;}
.dot{width:8px;height:8px;border-radius:50%;background:var(--ok);box-shadow:0 0 8px var(--ok);animation:pulse 1.5s infinite;}
.dot.paused{background:var(--warn);box-shadow:none;animation:none;}
.dot.err{background:var(--bad);box-shadow:0 0 8px var(--bad);}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1);}50%{opacity:.4;transform:scale(.82);}}
.telemetry-bar{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;background:var(--card2);border:1px solid var(--border);border-radius:10px;padding:10px 14px;font-size:.78rem;}
.tb-left,.tb-right{display:flex;align-items:center;gap:10px;flex-wrap:wrap;}
.controls{display:flex;gap:8px;align-items:center;flex-wrap:wrap;}
input,textarea,select{background:#0b111d;color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 10px;font-family:ui-monospace,Consolas,monospace;font-size:.8rem;}
button{background:var(--accent);color:#04111d;border:none;border-radius:8px;padding:7px 12px;font-weight:700;cursor:pointer;font-size:.8rem;}
button.sec{background:#162235;color:var(--text);border:1px solid var(--border);}
button:hover{filter:brightness(1.08);}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:12px;}
.card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:15px;transition:border-color .25s;}
.card.flash{border-color:var(--accent);}
.label{font-size:.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;display:flex;justify-content:space-between;align-items:center;}
.val{font-size:1.38rem;font-weight:700;margin-top:6px;font-family:ui-monospace,Consolas,monospace;}
.sub{font-size:.76rem;color:var(--muted);margin-top:4px;word-break:break-all;}
.two{display:grid;grid-template-columns:1.15fr .85fr;gap:16px;}
@media(max-width:920px){.two{grid-template-columns:1fr;}}
textarea{width:100%;min-height:155px;resize:vertical;margin:10px 0;}
pre{background:#080c14;border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;font-size:.76rem;max-height:240px;}
table{width:100%;border-collapse:collapse;font-size:.8rem;margin-top:10px;}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--border);}
th{color:var(--muted);font-weight:600;font-size:.72rem;text-transform:uppercase;}
.mono{font-family:ui-monospace,Consolas,monospace;}
.inline-form{display:grid;grid-template-columns:1fr 1fr auto;gap:8px;margin-top:10px;}
.inline-form input{width:100%;min-width:0;}
@media(max-width:600px){.inline-form{grid-template-columns:1fr;}}
a.link{color:var(--accent);font-size:.8rem;text-decoration:none;font-weight:600;}
a.link:hover{text-decoration:underline;}
.badge{display:inline-block;padding:2px 7px;border-radius:6px;font-size:.7rem;font-weight:700;}
.badge.pass{background:#052e16;color:var(--ok);border:1px solid #14532d;}
.badge.fail{background:#450a0a;color:var(--bad);border:1px solid #7f1d1d;}
.spark-wrap{margin-top:10px;background:#080c14;border:1px solid var(--border);border-radius:8px;padding:10px;}
.spark-wrap svg{width:100%;height:74px;display:block;}
.feed{max-height:175px;overflow:auto;margin-top:10px;display:grid;gap:6px;font-family:ui-monospace,Consolas,monospace;font-size:.74rem;}
.feed-item{padding:6px 8px;background:#080c14;border:1px solid var(--border);border-radius:6px;display:flex;justify-content:space-between;gap:8px;}
.feed-item.new{border-color:var(--ok);}
.nav-links{display:flex;gap:12px;align-items:center;flex-wrap:wrap;}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>
      OUROBOROS SENTINEL v3.2
      <span id="rpcPill" class="pill"><span id="liveDot" class="dot"></span><span id="rpcLabel">CONNECTING...</span></span>
    </h1>
    <div class="controls">
      <div class="nav-links">
        <a class="link" href="/scan">Scanner (/scan)</a>
        <a class="link" href="/leaderboard">Leaderboard</a>
        <a class="link" href="/.well-known/x402" target="_blank">x402</a>
      </div>
      <input id="apiKey" type="password" placeholder="X-API-Key (admin)">
      <button onclick="refreshAll(true)">Refresh Now</button>
    </div>
  </header>

  <section class="telemetry-bar">
    <div class="tb-left">
      <span class="mono"><strong>STREAM:</strong> <span id="streamState" style="color:var(--ok)">LIVE</span></span>
      <span class="mono">Last Sync: <span id="lastSync">--:--:-- UTC</span></span>
      <span class="mono">RPC Latency: <span id="latBadge">-- ms</span></span>
      <span class="mono">Next Tick: <span id="countdown">5s</span></span>
    </div>
    <div class="tb-right">
      <label class="mono" for="pollSel">Interval:</label>
      <select id="pollSel" onchange="changeInterval()">
        <option value="5" selected>5s (Real-Time)</option>
        <option value="10">10s</option>
        <option value="30">30s</option>
      </select>
      <button id="pauseBtn" class="sec" onclick="togglePause()">Pause</button>
    </div>
  </section>

  <section class="grid">
    <div class="card" id="cardChain">
      <div class="label"><span>Base Mainnet (8453)</span><span id="blockDelta" class="mono" style="color:var(--ok)"></span></div>
      <div id="chainVal" class="val">--</div>
      <div id="rpcSub" class="sub">Probing RPC...</div>
    </div>
    <div class="card" id="cardTreasury">
      <div class="label"><span>Base Treasury</span><span class="mono">0% Fee</span></div>
      <div id="usdcVal" class="val">$0.00</div>
      <div id="ethSub" class="sub">Gas Shield: -- ETH</div>
    </div>
    <div class="card" id="cardOracle">
      <div class="label"><span>Oracle Attestations</span><span id="passRate" class="mono">--%</span></div>
      <div id="nonceVal" class="val">--</div>
      <div id="oracleSub" class="sub">Pass: 0 | Fail: 0 | Webhooks: 0</div>
    </div>
    <div class="card" id="cardRev">
      <div class="label"><span>Pipeline &amp; Revenue</span><span id="activeBadge" class="mono">0 active</span></div>
      <div id="revVal" class="val">$0</div>
      <div id="cliSub" class="sub">Pipeline: $0/mo | Leads: 0</div>
    </div>
    <div class="card" id="cardMcp">
      <div class="label"><span>MCP &amp; Rug-Pull Guard</span><span class="mono" style="color:var(--ok)">ONLINE</span></div>
      <div id="pinsVal" class="val">0 pins</div>
      <div id="mcpSub" class="sub">Remote /mcp + x402 v2</div>
    </div>
    <div class="card" id="cardEngine">
      <div class="label"><span>Edge Engine &amp; Cron</span><span class="mono">$0/mo</span></div>
      <div id="engineVal" class="val">v3.2</div>
      <div id="cronSub" class="sub">Py AST (10) + TS/JS (6) | 24/7 Cron</div>
    </div>
  </section>

  <section class="two">
    <div class="card">
      <div class="label"><span>Real-Time RPC Latency &amp; Heartbeat (ms)</span><span id="sparkStats" class="mono">min -- / avg -- / max --</span></div>
      <div class="spark-wrap">
        <svg id="latSvg" viewBox="0 0 420 74" preserveAspectRatio="none">
          <polyline id="latLine" fill="none" stroke="#38bdf8" stroke-width="2" points=""></polyline>
        </svg>
      </div>
      <div class="sub" id="snapSub">Cloud Cron Snapshots: waiting...</div>
    </div>
    <div class="card">
      <div class="label"><span>Live Telemetry Event Feed</span><span id="tickCount" class="mono">0 ticks</span></div>
      <div id="eventFeed" class="feed"><div class="feed-item"><span>Connecting to Cloudflare Edge telemetry...</span><span>--</span></div></div>
    </div>
  </section>

  <section class="card">
    <div class="label"><span>Recent Immutable Attestations (Cloudflare D1)</span><span id="attMeta" class="mono">Live public feed</span></div>
    <table><thead><tr><th>Nonce</th><th>Repo</th><th>Status</th><th>CWEs</th><th>Certificate</th></tr></thead>
    <tbody id="ledgerBody"><tr><td colspan="5" class="sub">Loading live attestations...</td></tr></tbody></table>
  </section>

  <section class="two">
    <div class="card">
      <div class="label">Live Security Auditor &amp; EIP-712 (Python + TS/JS)</div>
      <textarea id="codeInput">@require_auth
def withdraw_vault(vault_id, current_user):
    vault = db.get_by_id(vault_id)
    assert vault.owner == current_user.id
    return vault
</textarea>
      <div class="controls">
        <button onclick="runAudit(false)">Run Audit</button>
        <button class="sec" onclick="runAudit(true)">Audit + EIP-712 Attest</button>
      </div>
    </div>
    <div class="card">
      <div class="label">Audit &amp; Attestation Output</div>
      <pre id="auditOut">Ready. Enter X-API-Key above for authenticated /audit or /oracle/attest.</pre>
    </div>
  </section>

  <section class="two">
    <div class="card">
      <div class="label"><span>Clients &amp; Leads Registry</span><span class="mono">Admin Key</span></div>
      <div class="inline-form">
        <input id="cliName" placeholder="Client name">
        <input id="cliRepo" placeholder="org/repo">
        <button class="sec" onclick="addClient()">Add Client</button>
      </div>
      <table><thead><tr><th>Name</th><th>Repo</th><th>Status</th><th>Retainer</th></tr></thead>
      <tbody id="clientsBody"><tr><td colspan="4" class="sub">Enter X-API-Key to load full client registry.</td></tr></tbody></table>
    </div>
    <div class="card">
      <div class="label"><span>Income &amp; USDC Revenue Ledger</span><span class="mono">Admin Key</span></div>
      <div class="inline-form">
        <input id="incAmt" type="number" step="0.01" placeholder="Amount USDC">
        <input id="incRepo" placeholder="org/repo (optional)">
        <button class="sec" onclick="addIncome()">Record USDC</button>
      </div>
      <table><thead><tr><th>Amount</th><th>Repo</th><th>Status</th><th>Tx Hash</th></tr></thead>
      <tbody id="incomeBody"><tr><td colspan="4" class="sub">Enter X-API-Key to load income ledger.</td></tr></tbody></table>
    </div>
  </section>
</div>
<script>
const keyEl=document.getElementById('apiKey');
const savedKey=sessionStorage.getItem('ouro_key');
if(savedKey)keyEl.value=savedKey;
keyEl.addEventListener('change',()=>{sessionStorage.setItem('ouro_key',keyEl.value.trim());refreshBusiness();});

let pollSec=5,secsLeft=5,paused=false,ticks=0;
let lastBlock=0,lastNonce=0,lastLeads=0,lastSettled=0;
const latHistory=[],feedItems=[];

function hdrs(){const k=keyEl.value.trim();const h={'Content-Type':'application/json'};if(k)h['X-API-Key']=k;return h;}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function flashCard(id){const el=document.getElementById(id);if(!el)return;el.classList.add('flash');setTimeout(()=>el.classList.remove('flash'),650);}
function pushEvent(msg,isNew){
  const t=new Date().toISOString().slice(11,19)+'Z';
  feedItems.unshift({t,msg,isNew});
  if(feedItems.length>20)feedItems.pop();
  document.getElementById('eventFeed').innerHTML=feedItems.map(e=>'<div class="feed-item'+(e.isNew?' new':'')+'"><span>'+esc(e.msg)+'</span><span style="color:var(--muted)">'+esc(e.t)+'</span></div>').join('');
}
function renderSparkline(){
  if(!latHistory.length)return;
  const min=Math.min(...latHistory),max=Math.max(...latHistory),avg=Math.round(latHistory.reduce((a,b)=>a+b,0)/latHistory.length);
  document.getElementById('sparkStats').textContent='min '+min+'ms / avg '+avg+'ms / max '+max+'ms';
  const span=Math.max(max-min,10);
  const pts=latHistory.map((v,i)=>{
    const x=latHistory.length===1?210:Math.round((i/(latHistory.length-1))*412)+4;
    const y=Math.round(66-((v-min)/span)*56);
    return x+','+y;
  }).join(' ');
  document.getElementById('latLine').setAttribute('points',pts);
}

async function refreshTelemetry(manual){
  const t0=performance.now();
  try{
    const r=await fetch('/api/v1/telemetry',{cache:'no-store'});
    const d=await r.json();
    const clientMs=Math.round(performance.now()-t0);
    const latMs=d.rpc_latency_ms??clientMs;
    ticks++;
    latHistory.push(latMs);
    if(latHistory.length>30)latHistory.shift();
    renderSparkline();

    const p=document.getElementById('rpcPill');
    const dot=document.getElementById('liveDot');
    const ok=!!d.rpc_connected;
    p.className='pill '+(ok?'ok':'bad');
    dot.className='dot'+(paused?' paused':(ok?'':' err'));
    document.getElementById('rpcLabel').textContent=ok?'BASE 8453 LIVE':'RPC DEGRADED';
    document.getElementById('lastSync').textContent=(d.server_time_utc||new Date().toISOString()).slice(11,19)+' UTC';
    document.getElementById('latBadge').textContent=latMs+' ms (edge '+clientMs+'ms)';
    document.getElementById('tickCount').textContent=ticks+' ticks';

    const blk=Number(d.latest_block||0);
    if(lastBlock&&blk>lastBlock){
      document.getElementById('blockDelta').textContent='+'+(blk-lastBlock)+' blk';
      flashCard('cardChain');
      pushEvent('Base block #'+blk+' (+'+(blk-lastBlock)+') | '+latMs+'ms',false);
    }else if(ticks===1||manual){
      pushEvent('Telemetry synced | Base #'+blk+' | '+latMs+'ms | '+d.oracle_nonce+' attestations',false);
    }
    lastBlock=blk;

    document.getElementById('chainVal').textContent=blk?('#'+blk.toLocaleString()):('ID '+(d.chain_id||8453));
    document.getElementById('rpcSub').textContent=(d.rpc_error||d.rpc_endpoint||'')+' · '+latMs+'ms';
    document.getElementById('usdcVal').textContent='$'+Number(d.settled_usdc||0).toFixed(2);
    document.getElementById('ethSub').textContent='Gas Shield: '+(d.gas_shield_eth??'0')+' ETH · '+(d.owner_treasury||'').slice(0,10)+'...';

    const nonce=Number(d.oracle_nonce||0);
    if(lastNonce&&nonce>lastNonce){flashCard('cardOracle');pushEvent('NEW ATTESTATION #'+nonce+' recorded on D1!',true);}
    lastNonce=nonce;
    const passN=Number(d.attestation_pass||0),failN=Number(d.attestation_fail||0),totA=passN+failN;
    document.getElementById('nonceVal').textContent='#'+nonce;
    document.getElementById('passRate').textContent=totA?Math.round((passN/totA)*100)+'% pass':'--';
    document.getElementById('oracleSub').textContent='Pass: '+passN+' | Fail: '+failN+' | Webhooks: '+(d.webhook_events_processed||0);

    const rev=d.revenue||{};
    const leads=Number(rev.total_clients||0),settled=Number(rev.settled_usdc_total||0);
    if(lastLeads&&leads>lastLeads){flashCard('cardRev');pushEvent('NEW LEAD captured! Total leads: '+leads,true);}
    if(lastSettled&&settled>lastSettled){flashCard('cardRev');pushEvent('USDC PAYMENT SETTLED! Total: $'+settled,true);}
    lastLeads=leads;lastSettled=settled;
    document.getElementById('revVal').textContent='$'+settled.toLocaleString();
    document.getElementById('activeBadge').textContent=(rev.active_clients||0)+' active';
    document.getElementById('cliSub').textContent='Pipeline: $'+Number(rev.pipeline_mrr_usdc||0).toLocaleString()+'/mo | Leads: '+leads;

    document.getElementById('pinsVal').textContent=(d.mcp_pins_count||0)+' pins';
    document.getElementById('engineVal').textContent='v'+(d.version||'3.2.0');
    document.getElementById('cronSub').textContent='Py AST (10) + TS/JS (6) | Snapshots: '+(d.snapshots_count||0);

    if(d.latest_snapshot){
      const s=d.latest_snapshot;
      document.getElementById('snapSub').textContent='Latest Cloud Cron ('+s.cron+'): '+s.created_at+' · Block #'+s.base_block+' · Stars: '+s.repo_stars;
    }else{
      document.getElementById('snapSub').textContent='24/7 Cloudflare Cron active (0 8 * * * & 0 */2 * * *)';
    }

    const tb=document.getElementById('ledgerBody');
    const atts=d.recent_attestations||[];
    if(atts.length){
      tb.innerHTML=atts.map(a=>'<tr><td class="mono">#'+esc(a.nonce)+'</td><td class="mono">'+esc(a.repository)+'</td><td><span class="badge '+(a.audit_passed?'pass':'fail')+'">'+(a.audit_passed?'PASS':'FAIL')+'</span></td><td>'+esc(a.cwe_violations)+'</td><td class="mono"><a class="link" href="/verify/'+esc(a.nonce)+'" target="_blank">'+esc((a.eip712_digest||'').slice(0,18))+'...</a></td></tr>').join('');
    }
  }catch(e){
    document.getElementById('rpcPill').className='pill bad';
    document.getElementById('rpcLabel').textContent='OFFLINE';
    pushEvent('Telemetry poll error: '+e.message,false);
  }
}

async function runAudit(attest){
  const ep=attest?'/oracle/attest':'/audit';
  const code=document.getElementById('codeInput').value;
  const r=await fetch(ep,{method:'POST',headers:hdrs(),body:JSON.stringify({code})});
  const d=await r.json();
  document.getElementById('auditOut').textContent=JSON.stringify(d,null,2);
  refreshAll(true);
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
  if(!keyEl.value.trim())return;
  const rc=await fetch('/clients',{headers:hdrs()});
  if(rc.ok){
    const dc=await rc.json();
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
function changeInterval(){pollSec=parseInt(document.getElementById('pollSel').value,10)||5;secsLeft=pollSec;document.getElementById('countdown').textContent=secsLeft+'s';}
function togglePause(){
  paused=!paused;
  document.getElementById('pauseBtn').textContent=paused?'Resume':'Pause';
  document.getElementById('streamState').textContent=paused?'PAUSED':'LIVE';
  document.getElementById('streamState').style.color=paused?'var(--warn)':'var(--ok)';
  document.getElementById('liveDot').className='dot'+(paused?' paused':'');
}
function refreshAll(manual){secsLeft=pollSec;refreshTelemetry(!!manual);refreshBusiness();}
refreshAll(false);
setInterval(()=>{
  if(paused)return;
  secsLeft--;
  if(secsLeft<=0){secsLeft=pollSec;refreshTelemetry(false);}
  document.getElementById('countdown').textContent=secsLeft+'s';
},1000);
</script>
</body>
</html>
"""


class Default(WorkerEntrypoint):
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

            if path in ("/.well-known/glama.json", "/mcp/.well-known/glama.json"):
                return self._json_response(
                    200,
                    {
                        "$schema": "https://glama.ai/mcp/schemas/connector.json",
                        "claim": "glama_claim_Zol85E3tlGjS_ADo2dHL9c0afVd8oLs8",
                    },
                    req_id,
                )

            if path in ("/.well-known/x402", "/.well-known/x402.json", "/discovery/resources"):
                return self._json_response(
                    200,
                    {
                        "x402Version": 2,
                        "service": "Ouroboros Sentinel v3.0 — Edge Python & MCP Security Oracle",
                        "network": "eip155:8453",
                        "asset": usdc_contract,
                        "payTo": owner_treasury,
                        "resources": [
                            {
                                "resource": f"{origin}/x402/mcp-check",
                                "method": "POST",
                                "price": "$0.02",
                                "amountUsdc": "0.02",
                                "network": "eip155:8453",
                                "asset": usdc_contract,
                                "payTo": owner_treasury,
                                "paymentHeader": "X-Payment-Tx",
                                "description": "Fast MCP tool-poisoning, CWE-22/918 pre-flight check + cryptographic tool-manifest hash pin.",
                            },
                            {
                                "resource": f"{origin}/x402/audit",
                                "method": "POST",
                                "price": "$1.00",
                                "amountUsdc": "1.00",
                                "network": "eip155:8453",
                                "asset": usdc_contract,
                                "payTo": owner_treasury,
                                "paymentHeader": "X-Payment-Tx",
                                "description": "Deep 10-check Python AST/CWE audit + signed EIP-712 AuditAttestation + public Trust Page.",
                            },
                        ],
                        "freeEndpoints": [
                            f"{origin}/scan",
                            f"{origin}/leaderboard",
                            f"{origin}/api/v1/reputation/{{org}}/{{repo}}",
                            f"{origin}/llms.txt",
                            f"{origin}/openapi.json",
                        ],
                    },
                    req_id,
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

            if path == "/api/v1/telemetry":
                t0 = time.time()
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
                rpc_latency_ms = int((time.time() - t0) * 1000)
                rev = await ledger.revenue_summary()
                mrr_row = _to_py(
                    await self.env.DB.prepare(
                        "SELECT COALESCE(SUM(monthly_retainer_usdc), 0) AS m FROM clients"
                    ).first()
                )
                rev["pipeline_mrr_usdc"] = float((mrr_row or {}).get("m") or 0) if isinstance(mrr_row, dict) else 0.0
                recent_atts = await ledger.recent_attestations(limit=10)
                pass_row = _to_py(
                    await self.env.DB.prepare(
                        "SELECT SUM(CASE WHEN audit_passed = 1 THEN 1 ELSE 0 END) AS p, "
                        "SUM(CASE WHEN audit_passed = 0 THEN 1 ELSE 0 END) AS f "
                        "FROM attestations"
                    ).first()
                )
                pins_row = _to_py(
                    await self.env.DB.prepare(
                        "SELECT COUNT(*) AS c FROM mcp_manifest_pins"
                    ).first()
                )
                snap_count_row = _to_py(
                    await self.env.DB.prepare(
                        "SELECT COUNT(*) AS c FROM ops_snapshots"
                    ).first()
                )
                latest_snap = _to_py(
                    await self.env.DB.prepare(
                        "SELECT cron, base_block, treasury_usdc, leads_count, "
                        "active_clients, settled_usdc, attestation_count, repo_stars, created_at "
                        "FROM ops_snapshots ORDER BY snapshot_id DESC LIMIT 1"
                    ).first()
                )
                telemetry["rpc_latency_ms"] = rpc_latency_ms
                telemetry["server_time_utc"] = time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
                )
                telemetry["version"] = "3.2.3"
                telemetry["webhook_events_processed"] = wh_count
                telemetry["attestation_pass"] = int((pass_row or {}).get("p") or 0) if isinstance(pass_row, dict) else 0
                telemetry["attestation_fail"] = int((pass_row or {}).get("f") or 0) if isinstance(pass_row, dict) else 0
                telemetry["mcp_pins_count"] = int((pins_row or {}).get("c") or 0) if isinstance(pins_row, dict) else 0
                telemetry["snapshots_count"] = int((snap_count_row or {}).get("c") or 0) if isinstance(snap_count_row, dict) else 0
                telemetry["latest_snapshot"] = latest_snap if isinstance(latest_snap, dict) else None
                telemetry["revenue"] = rev
                telemetry["recent_attestations"] = recent_atts
                return self._json_response(200, telemetry, req_id)

            if path == "/ops/briefing":
                err = self._check_api_key(request, req_id)
                if err:
                    return err
                snaps = _to_py(
                    await self.env.DB.prepare(
                        "SELECT snapshot_id, cron, base_block, treasury_usdc, "
                        "leads_count, active_clients, settled_usdc, attestation_count, "
                        "repo_stars, created_at FROM ops_snapshots "
                        "ORDER BY snapshot_id DESC LIMIT 10"
                    ).all()
                )
                return self._json_response(
                    200,
                    {"snapshots": list(snaps.get("results", [])) if isinstance(snaps, dict) else []},
                    req_id,
                )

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

        if method == "POST":
            max_line_len = _env_int(
                self.env, "PEP8_MAX_LINE_LENGTH", PEP8_MAX_LINE_LENGTH
            )
            default_repo = _env_str(
                self.env, "OUROBOROS_DEFAULT_REPO", DEFAULT_REPO_NAME
            )
            github_token = _env_str(self.env, "GITHUB_TOKEN", "")

            if path == "/mcp/pin":
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                repo_name = str(payload.get("repository", "")).strip()
                code = str(payload.get("code", ""))
                if not repo_name or not code:
                    return self._json_response(400, {"error": "Both 'repository' and 'code' are required"}, req_id)
                report = OuroborosAuditor.audit_code_or_patch(code, max_line_length=max_line_len)
                manifest_sha = "0x" + hashlib.sha256(code.encode("utf-8")).hexdigest()
                att = await self._issue_attestation(ledger, repo_name, report, 0.0)
                pin_res = await ledger.pin_or_verify_manifest(repo_name, manifest_sha, att["eip712_digest"])
                return self._json_response(
                    200,
                    {"pin": pin_res, "security_grade": report.security_grade, "audit": asdict(report)},
                    req_id,
                )

            if path == "/mcp":
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                rpc_id = payload.get("id")
                rpc_method = str(payload.get("method", ""))
                params = payload.get("params") or {}
                if rpc_method == "notifications/initialized":
                    return Response("", status=202, headers=self._headers("application/json", req_id))
                if rpc_method == "initialize":
                    return self._json_response(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": rpc_id,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "ouroboros-sentinel-edge", "version": "3.1.0"},
                            },
                        },
                        req_id,
                    )
                if rpc_method == "tools/list":
                    tools = [
                        {"name": "audit_python_code", "description": "Run 10-check deterministic Python AST/CWE & MCP-POISON audit with EIP-712 attestation.", "inputSchema": {"type": "object", "properties": {"code": {"type": "string"}, "repository": {"type": "string"}}, "required": ["code"]}},
                        {"name": "scan_github_pr", "description": "Audit a public GitHub PR or Python file URL and mint an EIP-712 certificate.", "inputSchema": {"type": "object", "properties": {"github_url": {"type": "string"}}, "required": ["github_url"]}},
                        {"name": "check_repo_reputation", "description": "Query live security reputation, grade, and Trust Page for a GitHub repository.", "inputSchema": {"type": "object", "properties": {"repository": {"type": "string"}}, "required": ["repository"]}},
                        {"name": "verify_before_install", "description": "Pre-flight ALLOW/WARN/BLOCK security gate before installing a third-party MCP server.", "inputSchema": {"type": "object", "properties": {"repository": {"type": "string"}, "github_url": {"type": "string"}}, "required": ["repository"]}},
                        {"name": "pin_mcp_manifest", "description": "Cryptographic MCP Rug-Pull Firewall: pin or verify an MCP server's canonical manifest hash against silent drift.", "inputSchema": {"type": "object", "properties": {"repository": {"type": "string"}, "code": {"type": "string"}}, "required": ["repository", "code"]}},
                        {"name": "x402_paid_audit", "description": "HTTP 402 (x402) Base Mainnet USDC pay-per-audit oracle ($1.00 USDC).", "inputSchema": {"type": "object", "properties": {"code": {"type": "string"}, "github_url": {"type": "string"}, "payment_tx_hash": {"type": "string"}}}},
                    ]
                    return self._json_response(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": tools}}, req_id)
                if rpc_method == "tools/call":
                    t_name = str(params.get("name", ""))
                    t_args = params.get("arguments") or {}
                    tool_out: Dict[str, Any] = {}
                    if t_name == "audit_python_code":
                        code = str(t_args.get("code", ""))
                        repo_n = str(t_args.get("repository", "")).strip() or "mcp/remote"
                        rep = OuroborosAuditor.audit_code_or_patch(code, max_line_length=max_line_len)
                        att = await self._issue_attestation(ledger, repo_n, rep, 0.0)
                        n = att["typed_data_v4"]["message"]["nonce"]
                        tool_out = {"nonce": n, "certificate_url": f"{origin}/verify/{n}", "audit": asdict(rep)}
                    elif t_name == "scan_github_pr":
                        repo_n, src, ferr = await fetch_github_target(str(t_args.get("github_url", "")), github_token)
                        if ferr:
                            tool_out = {"error": ferr}
                        else:
                            rep = OuroborosAuditor.audit_code_or_patch(src, max_line_length=max_line_len)
                            att = await self._issue_attestation(ledger, repo_n, rep, 0.0)
                            n = att["typed_data_v4"]["message"]["nonce"]
                            tool_out = {"nonce": n, "repository": repo_n, "certificate_url": f"{origin}/verify/{n}", "audit": asdict(rep)}
                    elif t_name == "check_repo_reputation":
                        repo_n = str(t_args.get("repository", "")).strip()
                        hist = await ledger.repo_history(repo_n, limit=5)
                        latest = hist[0] if hist else None
                        tool_out = {"repository": repo_n, "continuously_monitored": await ledger.is_repo_monitored(repo_n), "status": "UNAUDITED" if not latest else ("PASS" if latest["audit_passed"] else "FAIL"), "trust_page_url": f"{origin}/trust/{repo_n}", "badge_url": f"{origin}/badge/{repo_n}.svg"}
                    elif t_name == "verify_before_install":
                        repo_n = str(t_args.get("repository", "")).strip()
                        hist = await ledger.repo_history(repo_n, limit=3)
                        latest = hist[0] if hist else None
                        mon = await ledger.is_repo_monitored(repo_n)
                        if latest and not latest["audit_passed"]:
                            verdict = "BLOCK"
                        elif latest and latest["audit_passed"]:
                            verdict = "ALLOW"
                        else:
                            verdict = "WARN"
                        tool_out = {"verdict": verdict, "repository": repo_n, "continuously_monitored": mon, "trust_page_url": f"{origin}/trust/{repo_n}"}
                    elif t_name == "pin_mcp_manifest":
                        repo_n = str(t_args.get("repository", "")).strip()
                        code = str(t_args.get("code", ""))
                        rep = OuroborosAuditor.audit_code_or_patch(code, max_line_length=max_line_len)
                        m_sha = "0x" + hashlib.sha256(code.encode("utf-8")).hexdigest()
                        att = await self._issue_attestation(ledger, repo_n, rep, 0.0)
                        tool_out = {"pin": await ledger.pin_or_verify_manifest(repo_n, m_sha, att["eip712_digest"]), "security_grade": rep.security_grade}
                    elif t_name == "x402_paid_audit":
                        tool_out = {"x402Version": 2, "endpoint": f"{origin}/x402/audit", "network": "eip155:8453", "asset": usdc_contract, "amountUsdc": "1.00", "payTo": owner_treasury, "header": "X-Payment-Tx"}
                    else:
                        return self._json_response(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown tool: {t_name}"}}, req_id)
                    return self._json_response(200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "text", "text": json.dumps(tool_out, indent=2)}]}}, req_id)
                return self._json_response(200, {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown method: {rpc_method}"}}, req_id)

            if path == "/x402/mcp-check":
                tx_hash = (
                    request.headers.get("X-Payment-Tx")
                    or request.headers.get("X-Payment")
                    or ""
                ).strip()
                if not re.match(r"^0x[0-9a-fA-F]{64}$", tx_hash):
                    req_spec = {
                        "x402Version": 2,
                        "network": "eip155:8453",
                        "chainId": BASE_CHAIN_ID,
                        "asset": usdc_contract,
                        "symbol": "USDC",
                        "amountUsdc": "0.02",
                        "payTo": owner_treasury,
                        "header": "X-Payment-Tx",
                        "description": "Pay $0.02 USDC on Base Mainnet (eip155:8453) and retry with X-Payment-Tx for fast MCP tool-poisoning + manifest hash verification.",
                    }
                    hdrs = self._headers("application/json", req_id)
                    hdrs["X-Payment-Required"] = json.dumps(req_spec, separators=(",", ":"))
                    return Response(
                        json.dumps({"error": "Payment Required", "x402": req_spec}, indent=2),
                        status=402,
                        headers=hdrs,
                    )
                if await ledger.tx_hash_exists(tx_hash):
                    return self._json_response(409, {"error": "Payment tx_hash already consumed"}, req_id)
                check = await verify_base_usdc_tx(rpc_url, tx_hash, owner_treasury, usdc_contract)
                if not check.get("verified") or float(check.get("settled_usdc", 0.0)) < 0.02:
                    return self._json_response(402, {"error": "Base Mainnet USDC payment (< $0.02) not verified", "verification": check}, req_id)
                payload, err = await self._read_json_body(request, req_id)
                if err or payload is None:
                    return err
                code = str(payload.get("code", ""))
                repo_name = str(payload.get("repository", "")).strip() or "x402/mcp-agent"
                report = OuroborosAuditor.audit_code_or_patch(code, max_line_length=max_line_len)
                paid_amt = float(check["settled_usdc"])
                await ledger.record_income(
                    amount_usdc=paid_amt,
                    repository=repo_name,
                    tx_hash=tx_hash,
                    chain_id=BASE_CHAIN_ID,
                    status="verified",
                    notes="x402 mcp-check pre-flight",
                )
                manifest_hash = "0x" + hashlib.sha256(code.encode("utf-8")).hexdigest()
                return self._json_response(
                    200,
                    {
                        "x402_settled_usdc": paid_amt,
                        "verdict": "ALLOW" if report.passed else "BLOCK",
                        "manifest_sha256": manifest_hash,
                        "security_score": report.security_score,
                        "security_grade": report.security_grade,
                        "audit": asdict(report),
                    },
                    req_id,
                )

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
                            {"error": "Payment Required", "x402": req_spec},
                            indent=2,
                        ),
                        status=402,
                        headers=hdrs,
                    )
                if await ledger.tx_hash_exists(tx_hash):
                    return self._json_response(
                        409, {"error": "Payment tx_hash already consumed"}, req_id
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

    async def scheduled(self, controller: Any, env: Any, ctx: Any) -> None:
        """24/7 Cloudflare Edge Cron monitor (Base RPC + D1 + GitHub + optional email/webhook)."""
        ledger = D1Ledger(self.env.DB)
        owner_treasury = _env_str(self.env, "OWNER_TREASURY_ADDRESS", DEFAULT_OWNER_TREASURY)
        usdc_contract = _env_str(self.env, "BASE_NATIVE_USDC_CONTRACT", BASE_NATIVE_USDC_CONTRACT)
        rpc_url = _env_str(self.env, "BASE_MAINNET_RPC", DEFAULT_BASE_MAINNET_RPC)
        nonce = await ledger.current_nonce()
        telemetry = await probe_base_mainnet_settlement(
            rpc_url=rpc_url,
            owner_address=owner_treasury,
            usdc_contract=usdc_contract,
            expected_chain_id=_env_int(self.env, "BASE_CHAIN_ID", BASE_CHAIN_ID),
            interval_sec=_env_int(self.env, "GOVERNOR_INTERVAL_SEC", DEFAULT_GOVERNOR_INTERVAL_SEC),
            oracle_nonce=nonce,
        )
        summary = await ledger.revenue_summary()
        stars = 0
        try:
            st, body = await _http_fetch("https://api.github.com/repos/nedjmekqr/ouroboros-sentinel")
            if st == 200:
                stars = int(json.loads(body).get("stargazers_count", 0))
        except Exception:
            pass
        cron_expr = str(getattr(controller, "cron", "manual"))
        snap = {
            "cron": cron_expr,
            "base_block": int(telemetry.get("latest_block", 0)),
            "treasury_usdc": float(telemetry.get("settled_usdc", 0.0)),
            "leads_count": int(summary.get("total_clients", 0)),
            "active_clients": int(summary.get("active_clients", 0)),
            "settled_usdc": float(summary.get("settled_usdc_total", 0.0)),
            "attestation_count": max(0, nonce - 1),
            "repo_stars": stars,
        }
        await self.env.DB.prepare(
            "INSERT INTO ops_snapshots (cron, base_block, treasury_usdc, leads_count, "
            "active_clients, settled_usdc, attestation_count, repo_stars, summary_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        ).bind(
            snap["cron"], snap["base_block"], snap["treasury_usdc"], snap["leads_count"],
            snap["active_clients"], snap["settled_usdc"], snap["attestation_count"],
            snap["repo_stars"], json.dumps(snap, separators=(",", ":")), time.time()
        ).run()

        # Optional direct email via Resend API (free 3,000 emails/mo) if RESEND_API_KEY secret is set
        resend_key = _env_str(self.env, "RESEND_API_KEY", "")
        alert_email = _env_str(self.env, "ALERT_EMAIL", "nedjmekqr@gmail.com")
        if resend_key:
            await _http_fetch(
                "https://api.resend.com/emails",
                method="POST",
                headers={"Authorization": f"Bearer {resend_key}", "Content-Type": "application/json"},
                body=json.dumps({
                    "from": "Ouroboros Sentinel <onboarding@resend.dev>",
                    "to": [alert_email],
                    "subject": f"Ouroboros Sentinel Cloud Briefing — {snap['active_clients']} active | ${snap['settled_usdc']} USDC | {snap['repo_stars']}★",
                    "text": json.dumps(snap, indent=2),
                }),
            )

        # Optional direct webhook push (Discord/Telegram/Slack/ntfy) if ALERT_WEBHOOK_URL secret is set
        wh_url = _env_str(self.env, "ALERT_WEBHOOK_URL", "")
        if wh_url:
            await _http_fetch(
                wh_url,
                method="POST",
                headers={"Content-Type": "application/json"},
                body=json.dumps({"content": f"Ouroboros Sentinel ({cron_expr}): {json.dumps(snap)}"}),
            )
