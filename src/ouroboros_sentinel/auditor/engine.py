"""Deterministic AST compilation gate, PEP 8 check, and CWE static analysis."""

from __future__ import annotations

import ast
import hashlib
import re
from typing import Dict, List, Optional, Sequence, Set

from ..config import PEP8_MAX_LINE_LENGTH
from ..models import AuditFinding, AuditReport


class OuroborosAuditor:
    """Audits Python source files or unified diffs for syntax, style, and CWE flaws."""

    MUTATING_HTTP_METHODS = {"post", "put", "delete", "patch"}
    PUBLIC_ENDPOINT_NAMES = {
        "login",
        "register",
        "signup",
        "token",
        "refresh_token",
        "health",
        "livez",
        "readyz",
        "webhook",
    }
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
    CMD_INJECTION_SINKS = {"os.system", "os.popen"}
    CODE_EXEC_SINKS = {"eval", "exec", "builtins.eval", "builtins.exec"}
    UNSAFE_DESERIALIZATION_SINKS = {
        "pickle.loads",
        "pickle.load",
        "marshal.loads",
        "marshal.load",
    }
    SQL_EXEC_METHODS = {"execute", "executemany"}
    SQL_KEYWORD_RE = re.compile(
        r"\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b",
        re.IGNORECASE,
    )
    SECRET_KEY_NAMES = ("private_key", "priv_key", "mnemonic")
    HEX64_RE = re.compile(r"^(?:0[xX])?[0-9a-fA-F]{64}$")
    SECRET_PREFIX_RE = re.compile(r"(?:sk-proj-|ghp_|AKIA)[A-Za-z0-9_-]+")
    PATH_PARAM_NAMES = {
        "path",
        "file_path",
        "filepath",
        "filename",
        "target_path",
    }
    PATH_CONTAINMENT_TOKENS = (
        "resolve",
        "commonpath",
        "is_relative_to",
        "realpath",
        "abspath",
    )
    PATH_SINKS = {
        "open",
        "builtins.open",
        "Path",
        "pathlib.Path",
        "os.path.join",
    }
    SSRF_SINKS = {
        "requests.get",
        "requests.post",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "urllib.request.urlopen",
    }
    SSRF_VALIDATION_TOKENS = (
        "allowlist",
        "allowed_hosts",
        "urlparse",
        "ipaddress",
        "is_private",
    )
    MCP_POISON_PATTERNS = (
        "ignore previous",
        "ignore all previous",
        "<important>",
        "exfiltrate",
        "~/.ssh",
        ".env",
        "send to http",
        "disregard instructions",
        "do not tell the user",
    )

    @classmethod
    def extract_added_lines_from_diff(cls, diff_or_source: str) -> str:
        lines = diff_or_source.splitlines()
        is_diff = any(
            line.startswith("@@")
            or line.startswith("+++ ")
            or line.startswith("--- ")
            for line in lines
        )
        if not is_diff:
            return diff_or_source

        extracted: List[str] = []
        for line in lines:
            if (
                line.startswith("+++")
                or line.startswith("---")
                or line.startswith("@@")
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

        alias_map = cls._build_import_alias_map(tree)
        protected_routers = cls._find_protected_routers(tree, alias_map)
        cls._inspect_ssrf_scope(tree, "<module>", findings, alias_map)

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                cls._inspect_function_node(
                    node, findings, alias_map, protected_routers
                )
            elif isinstance(node, ast.Call):
                cls._inspect_call_node(node, findings, alias_map)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                cls._inspect_assignment_node(node, findings)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                cls._inspect_string_constant(node, findings)

        has_blockers = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
        return AuditReport(
            passed=(ast_valid and pep8_ok and not has_blockers),
            ast_valid=ast_valid,
            pep8_compliant=pep8_ok,
            max_line_length_observed=max_len,
            findings=findings,
            patch_sha256=patch_sha,
        )

    @classmethod
    def _call_dotted_name(cls, func_node: ast.expr) -> str:
        parts: List[str] = []
        current: ast.expr = func_node
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        else:
            return ""
        parts.reverse()
        return ".".join(parts)

    @classmethod
    def _build_import_alias_map(cls, tree: ast.AST) -> Dict[str, str]:
        alias_map: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name
                    alias_map[local] = alias.name
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for alias in node.names:
                    if alias.name == "*":
                        continue
                    local = alias.asname or alias.name
                    canonical = f"{module}.{alias.name}" if module else alias.name
                    alias_map[local] = canonical
        return alias_map

    @classmethod
    def _resolve_dotted_name(
        cls,
        dotted: str,
        alias_map: Dict[str, str],
    ) -> str:
        if not dotted or not alias_map:
            return dotted
        parts = dotted.split(".")
        for i in range(len(parts), 0, -1):
            prefix = ".".join(parts[:i])
            if prefix in alias_map:
                resolved_prefix = alias_map[prefix]
                rest = parts[i:]
                return (
                    f"{resolved_prefix}.{'.'.join(rest)}"
                    if rest
                    else resolved_prefix
                )
        return dotted

    @classmethod
    def _strip_docstring_stmts(cls, body: Sequence[ast.stmt]) -> List[ast.stmt]:
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            return list(body[1:])
        return list(body)

    @classmethod
    def _iter_direct_nodes(
        cls,
        roots: Sequence[ast.AST],
    ) -> List[ast.AST]:
        nodes: List[ast.AST] = []
        stack: List[ast.AST] = list(roots)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            nodes.append(node)
            stack.extend(ast.iter_child_nodes(node))
        return nodes

    @classmethod
    def _iter_direct_calls(
        cls,
        roots: Sequence[ast.AST],
    ) -> List[ast.Call]:
        calls = [
            node
            for node in cls._iter_direct_nodes(roots)
            if isinstance(node, ast.Call)
        ]
        calls.sort(key=lambda n: getattr(n, "lineno", 0))
        return calls

    @classmethod
    def _collect_ast_symbols(
        cls,
        roots: Sequence[ast.AST],
        alias_map: Dict[str, str],
    ) -> Set[str]:
        symbols: Set[str] = set()
        for node in cls._iter_direct_nodes(roots):
            if isinstance(node, ast.Name):
                symbols.add(node.id)
                if node.id in alias_map:
                    resolved = alias_map[node.id]
                    symbols.add(resolved)
                    symbols.add(resolved.rsplit(".", 1)[-1])
            elif isinstance(node, ast.Attribute):
                symbols.add(node.attr)
            elif isinstance(node, ast.Call):
                raw = cls._call_dotted_name(node.func)
                if raw:
                    resolved = cls._resolve_dotted_name(raw, alias_map)
                    symbols.add(resolved)
                    symbols.add(resolved.rsplit(".", 1)[-1])
        return symbols

    @classmethod
    def _collect_call_names(
        cls,
        roots: Sequence[ast.AST],
        alias_map: Dict[str, str],
    ) -> Set[str]:
        names: Set[str] = set()
        for call in cls._iter_direct_calls(roots):
            if isinstance(call.func, ast.Attribute):
                names.add(call.func.attr)
            raw = cls._call_dotted_name(call.func)
            if raw:
                resolved = cls._resolve_dotted_name(raw, alias_map)
                names.add(resolved)
                names.add(resolved.rsplit(".", 1)[-1])
        return names

    @classmethod
    def _extract_ssrf_url_arg(
        cls,
        dotted: str,
        call_node: ast.Call,
    ) -> Optional[ast.expr]:
        if dotted == "requests.request":
            if len(call_node.args) >= 2:
                return call_node.args[1]
            for kw in call_node.keywords:
                if kw.arg == "url":
                    return kw.value
            return call_node.args[0] if call_node.args else None
        if call_node.args:
            return call_node.args[0]
        for kw in call_node.keywords:
            if kw.arg == "url":
                return kw.value
        return None

    @classmethod
    def _inspect_ssrf_scope(
        cls,
        scope_node: ast.Module | ast.FunctionDef | ast.AsyncFunctionDef,
        scope_name: str,
        findings: List[AuditFinding],
        alias_map: Dict[str, str],
    ) -> None:
        stmts = cls._strip_docstring_stmts(scope_node.body)
        scope_symbols = cls._collect_ast_symbols(stmts, alias_map)
        if any(tok in scope_symbols for tok in cls.SSRF_VALIDATION_TOKENS):
            return
        for sub in cls._iter_direct_calls(stmts):
            raw_dotted = cls._call_dotted_name(sub.func)
            dotted = cls._resolve_dotted_name(raw_dotted, alias_map)
            if dotted not in cls.SSRF_SINKS:
                continue
            url_arg = cls._extract_ssrf_url_arg(dotted, sub)
            if url_arg is None:
                continue
            if isinstance(url_arg, ast.Constant) and isinstance(url_arg.value, str):
                continue
            findings.append(
                AuditFinding(
                    cwe_id="CWE-918",
                    severity="HIGH",
                    lineno=getattr(sub, "lineno", 1),
                    symbol=dotted,
                    message=(
                        f"Server-Side Request Forgery (CWE-918) in '{scope_name}': "
                        f"dynamic URL passed to '{dotted}' without host allowlist "
                        "or validation."
                    ),
                )
            )

    ROUTER_AUTH_KEYWORDS: tuple[str, ...] = (
        "auth",
        "verify",
        "token",
        "bearer",
        "jwt",
        "oauth",
        "api_key",
        "security",
        "session",
        "permission",
        "guard",
    )

    @classmethod
    def _has_router_auth_deps(
        cls,
        call_node: ast.Call,
        alias_map: Dict[str, str],
    ) -> bool:
        for kw in call_node.keywords:
            if kw.arg != "dependencies":
                continue
            dep_syms = cls._collect_ast_symbols([kw.value], alias_map)
            if not any(d in dep_syms for d in ("Depends", "Security")):
                continue
            for sym in dep_syms:
                if sym in cls.AUTH_IDENTIFIERS:
                    return True
                low = sym.lower()
                if any(k in low for k in cls.ROUTER_AUTH_KEYWORDS):
                    return True
        return False

    @classmethod
    def _find_protected_routers(
        cls,
        tree: ast.AST,
        alias_map: Dict[str, str],
    ) -> Set[str]:
        protected: Set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                val = node.value
                if not isinstance(val, ast.Call):
                    continue
                raw = cls._call_dotted_name(val.func)
                resolved = cls._resolve_dotted_name(raw, alias_map)
                ctor = resolved.rsplit(".", 1)[-1]
                if ctor in ("APIRouter", "FastAPI") and cls._has_router_auth_deps(
                    val, alias_map
                ):
                    targets = (
                        node.targets
                        if isinstance(node, ast.Assign)
                        else [node.target]
                    )
                    for tgt in targets:
                        if isinstance(tgt, ast.Name):
                            protected.add(tgt.id)
            elif isinstance(node, ast.Call):
                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "include_router"
                    and node.args
                    and isinstance(node.args[0], ast.Name)
                    and cls._has_router_auth_deps(node, alias_map)
                ):
                    protected.add(node.args[0].id)
        return protected

    @classmethod
    def _inspect_function_node(
        cls,
        fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
        findings: List[AuditFinding],
        alias_map: Dict[str, str],
        protected_routers: Optional[Set[str]] = None,
    ) -> None:
        decorator_source = " ".join(ast.unparse(d) for d in fn_node.decorator_list)
        body_stmts = cls._strip_docstring_stmts(fn_node.body)
        all_args = (
            list(fn_node.args.posonlyargs)
            + list(fn_node.args.args)
            + list(fn_node.args.kwonlyargs)
        )
        arg_names = {arg.arg for arg in all_args}
        default_exprs: List[ast.AST] = [
            d for d in fn_node.args.defaults if d is not None
        ] + [d for d in fn_node.args.kw_defaults if d is not None]

        decorator_symbols = cls._collect_ast_symbols(
            fn_node.decorator_list, alias_map
        )
        default_symbols = cls._collect_ast_symbols(default_exprs, alias_map)
        body_symbols = cls._collect_ast_symbols(body_stmts, alias_map)
        guard_symbols = decorator_symbols | default_symbols | body_symbols | arg_names

        has_auth_guard = any(
            tok in guard_symbols for tok in cls.AUTH_IDENTIFIERS
        )
        if not has_auth_guard and protected_routers:
            has_auth_guard = any(
                isinstance(dec, ast.Call)
                and isinstance(dec.func, ast.Attribute)
                and isinstance(dec.func.value, ast.Name)
                and dec.func.value.id in protected_routers
                for dec in fn_node.decorator_list
            )

        is_mutating_decorator = any(
            isinstance(dec, ast.Call)
            and isinstance(dec.func, ast.Attribute)
            and dec.func.attr.lower() in cls.MUTATING_HTTP_METHODS
            for dec in fn_node.decorator_list
        )
        is_mutating_route = is_mutating_decorator or fn_node.name.startswith(
            ("delete_", "transfer_", "withdraw_", "update_")
        )
        is_public_endpoint = fn_node.name.lower() in cls.PUBLIC_ENDPOINT_NAMES

        if is_mutating_route and not has_auth_guard and not is_public_endpoint:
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
        if user_key_args:
            has_ownership_check = any(
                "owner" in sym.lower() or sym == "current_user"
                for sym in body_symbols
            )
            for sub in cls._iter_direct_calls(body_stmts):
                func_name = (
                    sub.func.attr
                    if isinstance(sub.func, ast.Attribute)
                    else (sub.func.id if isinstance(sub.func, ast.Name) else "")
                )
                if func_name in cls.DIRECT_LOOKUP_SINKS and not has_ownership_check:
                    findings.append(
                        AuditFinding(
                            cwe_id="CWE-639",
                            severity="HIGH",
                            lineno=getattr(sub, "lineno", fn_node.lineno),
                            symbol=fn_node.name,
                            message=(
                                "Authorization Bypass Through User-Controlled "
                                f"Key (CWE-639) in '{fn_node.name}': direct "
                                f"lookup on {sorted(user_key_args)} without "
                                "ownership check."
                            ),
                        )
                    )
                    break

        path_args = {
            a
            for a in arg_names
            if a.lower() in cls.PATH_PARAM_NAMES
            or a.lower().endswith(("_path", "_file"))
        }
        body_call_names = cls._collect_call_names(body_stmts, alias_map)
        has_path_containment = any(
            tok in body_call_names for tok in cls.PATH_CONTAINMENT_TOKENS
        )
        if path_args and not has_path_containment:
            for sub in cls._iter_direct_calls(body_stmts):
                raw_dotted = cls._call_dotted_name(sub.func)
                dotted = cls._resolve_dotted_name(raw_dotted, alias_map)
                if dotted in cls.PATH_SINKS or dotted.startswith("shutil."):
                    findings.append(
                        AuditFinding(
                            cwe_id="CWE-22",
                            severity="HIGH",
                            lineno=getattr(sub, "lineno", fn_node.lineno),
                            symbol=fn_node.name,
                            message=(
                                f"Path Traversal (CWE-22) in '{fn_node.name}': "
                                f"filesystem call '{dotted}' on "
                                f"{sorted(path_args)} without path containment "
                                "check."
                            ),
                        )
                    )
                    break

        cls._inspect_ssrf_scope(fn_node, fn_node.name, findings, alias_map)

        docstring = ast.get_docstring(fn_node)
        if docstring:
            doc_lower = docstring.lower()
            matched_patterns = [
                pat for pat in cls.MCP_POISON_PATTERNS if pat in doc_lower
            ]
            if matched_patterns:
                dec_lower = decorator_source.lower()
                is_mcp_tool = "tool" in dec_lower or "mcp" in dec_lower
                kind = "MCP tool" if is_mcp_tool else "function"
                findings.append(
                    AuditFinding(
                        cwe_id="MCP-POISON",
                        severity="CRITICAL",
                        lineno=fn_node.lineno,
                        symbol=fn_node.name,
                        message=(
                            f"MCP Tool Poisoning (MCP-POISON) in {kind} "
                            f"'{fn_node.name}': docstring contains prompt-injection"
                            f"/exfiltration pattern '{matched_patterns[0]}'."
                        ),
                    )
                )

    @classmethod
    def _inspect_call_node(
        cls,
        call_node: ast.Call,
        findings: List[AuditFinding],
        alias_map: Dict[str, str],
    ) -> None:
        raw_dotted = cls._call_dotted_name(call_node.func)
        dotted = cls._resolve_dotted_name(raw_dotted, alias_map)
        lineno = getattr(call_node, "lineno", 1)

        if dotted in cls.CMD_INJECTION_SINKS:
            findings.append(
                AuditFinding(
                    cwe_id="CWE-78",
                    severity="CRITICAL",
                    lineno=lineno,
                    symbol=dotted,
                    message=(
                        f"OS Command Injection (CWE-78): dangerous shell "
                        f"execution call '{dotted}'."
                    ),
                )
            )
        elif dotted.startswith("subprocess."):
            has_shell_true = any(
                kw.arg == "shell"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
                for kw in call_node.keywords
            )
            if has_shell_true:
                findings.append(
                    AuditFinding(
                        cwe_id="CWE-78",
                        severity="CRITICAL",
                        lineno=lineno,
                        symbol=dotted,
                        message=(
                            f"OS Command Injection (CWE-78): '{dotted}' "
                            "invoked with shell=True."
                        ),
                    )
                )

        if dotted in cls.CODE_EXEC_SINKS:
            findings.append(
                AuditFinding(
                    cwe_id="CWE-94",
                    severity="CRITICAL",
                    lineno=lineno,
                    symbol=dotted,
                    message=(
                        f"Code Injection (CWE-94): dynamic code execution "
                        f"via '{dotted}'."
                    ),
                )
            )

        if dotted in cls.UNSAFE_DESERIALIZATION_SINKS:
            findings.append(
                AuditFinding(
                    cwe_id="CWE-502",
                    severity="HIGH",
                    lineno=lineno,
                    symbol=dotted,
                    message=(
                        "Deserialization of Untrusted Data (CWE-502): "
                        f"unsafe deserialization via '{dotted}'."
                    ),
                )
            )
        elif dotted == "yaml.load":
            has_safe_loader = any(
                kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value)
                for kw in call_node.keywords
            )
            if not has_safe_loader and len(call_node.args) >= 2:
                has_safe_loader = "SafeLoader" in ast.unparse(call_node.args[1])
            if not has_safe_loader:
                findings.append(
                    AuditFinding(
                        cwe_id="CWE-502",
                        severity="HIGH",
                        lineno=lineno,
                        symbol="yaml.load",
                        message=(
                            "Deserialization of Untrusted Data (CWE-502): "
                            "'yaml.load' called without SafeLoader."
                        ),
                    )
                )

        if (
            isinstance(call_node.func, ast.Attribute)
            and call_node.func.attr in cls.SQL_EXEC_METHODS
        ):
            query_arg: Optional[ast.expr] = (
                call_node.args[0] if call_node.args else None
            )
            if query_arg is None:
                for kw in call_node.keywords:
                    if kw.arg in ("sql", "query", "statement"):
                        query_arg = kw.value
                        break
            if query_arg is not None and (
                isinstance(query_arg, ast.JoinedStr)
                or (
                    isinstance(query_arg, ast.BinOp)
                    and isinstance(query_arg.op, (ast.Mod, ast.Add))
                )
            ):
                text_parts = [
                    sub.value
                    for sub in ast.walk(query_arg)
                    if isinstance(sub, ast.Constant)
                    and isinstance(sub.value, str)
                ]
                if cls.SQL_KEYWORD_RE.search(" ".join(text_parts)):
                    findings.append(
                        AuditFinding(
                            cwe_id="CWE-89",
                            severity="HIGH",
                            lineno=lineno,
                            symbol=call_node.func.attr,
                            message=(
                                "SQL Injection (CWE-89): dynamic SQL formatting "
                                f"passed to '.{call_node.func.attr}(...)'."
                            ),
                        )
                    )

    @classmethod
    def _inspect_assignment_node(
        cls,
        assign_node: ast.Assign | ast.AnnAssign,
        findings: List[AuditFinding],
    ) -> None:
        if isinstance(assign_node, ast.Assign):
            targets = assign_node.targets
            value = assign_node.value
        else:
            targets = [assign_node.target]
            value = assign_node.value

        if value is None or not (
            isinstance(value, ast.Constant) and isinstance(value.value, str)
        ):
            return
        if not cls.HEX64_RE.match(value.value.strip()):
            return

        lineno = getattr(assign_node, "lineno", 1)
        for target in targets:
            if isinstance(target, ast.Name):
                name = target.id
            elif isinstance(target, ast.Attribute):
                name = target.attr
            else:
                continue
            if any(k in name.lower() for k in cls.SECRET_KEY_NAMES):
                findings.append(
                    AuditFinding(
                        cwe_id="CWE-798",
                        severity="CRITICAL",
                        lineno=lineno,
                        symbol=name,
                        message=(
                            f"Hardcoded Secret (CWE-798): '{name}' assigned "
                            "a hardcoded 64-hex private key literal."
                        ),
                    )
                )

    @classmethod
    def _inspect_string_constant(
        cls,
        const_node: ast.Constant,
        findings: List[AuditFinding],
    ) -> None:
        val = const_node.value
        if not isinstance(val, str):
            return
        match = cls.SECRET_PREFIX_RE.search(val)
        if match:
            matched = match.group(0)
            prefix = matched[:8]
            findings.append(
                AuditFinding(
                    cwe_id="CWE-798",
                    severity="CRITICAL",
                    lineno=getattr(const_node, "lineno", 1),
                    symbol=f"{prefix}...",
                    message=(
                        "Hardcoded Secret (CWE-798): string constant "
                        "contains a known secret key prefix."
                    ),
                )
            )
