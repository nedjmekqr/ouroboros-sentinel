"""Thin Edge CLI for Ouroboros Sentinel (Python/TS/JS audit + SARIF 2.1.0).

Calls the hosted Cloudflare Edge Oracle (`https://api.ouroboros-sentinel.dev`)
with zero external dependencies and ephemeral (0-second raw-source retention) mode.
Private repositories and local files require explicit `--allow-edge-upload` consent.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import shlex
import sys
from typing import Any, Dict, List, Optional
import urllib.error
import urllib.request

from . import __version__ as CLIENT_VERSION

DEFAULT_EDGE_URL = "https://api.ouroboros-sentinel.dev"


def _sarif_level(severity: str) -> str:
    sev = str(severity).upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    if sev == "MEDIUM":
        return "warning"
    return "note"


def build_sarif_report(file_results: List[tuple[str, Dict[str, Any]]]) -> Dict[str, Any]:
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for uri, audit in file_results:
        for f in audit.get("findings", []) or []:
            rule_id = str(f.get("cwe_id", "SECURITY"))
            sev = str(f.get("severity", "HIGH"))
            if rule_id not in rules_map:
                rules_map[rule_id] = {
                    "id": rule_id,
                    "name": rule_id,
                    "shortDescription": {"text": f"Ouroboros Sentinel {rule_id}"},
                    "defaultConfiguration": {"level": _sarif_level(sev)},
                }
            results.append(
                {
                    "ruleId": rule_id,
                    "level": _sarif_level(sev),
                    "message": {"text": str(f.get("message", rule_id))},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": max(1, int(f.get("lineno") or 1))},
                            }
                        }
                    ],
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Ouroboros Sentinel",
                        "version": CLIENT_VERSION,
                        "informationUri": "https://ouroboros-sentinel.dev",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _check_edge_upload_consent(allow_flag: bool) -> Optional[str]:
    """Fail closed unless operator explicitly consents to TLS 1.3 Edge transmission."""
    env_allow = os.environ.get("OUROBOROS_ALLOW_EDGE_UPLOAD", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    consented = allow_flag or env_allow

    if os.environ.get("GITHUB_ACTIONS") == "true":
        vis = os.environ.get("GITHUB_REPOSITORY_VISIBILITY", "").strip().lower()
        is_private: Optional[bool] = True if vis in ("private", "internal") else (False if vis == "public" else None)
        ev_path = os.environ.get("GITHUB_EVENT_PATH", "").strip()
        if ev_path and Path(ev_path).is_file():
            try:
                ev = json.loads(Path(ev_path).read_text(encoding="utf-8"))
                priv_val = (ev.get("repository") or {}).get("private")
                if isinstance(priv_val, bool):
                    is_private = priv_val
            except Exception:
                pass
        if is_private is not False and not env_allow:
            return (
                "Refused: this GitHub Actions repository appears private/internal (or visibility is unknown). "
                "`--audit` transmits target .py/.ts/.js files over TLS 1.3 to api.ouroboros-sentinel.dev "
                "for ephemeral in-memory evaluation (0s retention). Pass `allow_private_edge_upload: 'true'` "
                "(or OUROBOROS_ALLOW_EDGE_UPLOAD=true) only if covered by an Enterprise Pilot DPA."
            )
        if not consented:
            return (
                "Refused: pass `--allow-edge-upload` (or set OUROBOROS_ALLOW_EDGE_UPLOAD=true) "
                "to confirm TLS 1.3 transmission to api.ouroboros-sentinel.dev."
            )
        return None

    if not consented:
        return (
            "Refused: `--audit` transmits target .py/.ts/.js files over TLS 1.3 to "
            "api.ouroboros-sentinel.dev for ephemeral in-memory AST analysis (0s raw-source retention, "
            "zero ledger writes). Re-run with `--allow-edge-upload` (or OUROBOROS_ALLOW_EDGE_UPLOAD=true) "
            "for non-sensitive code, or contact security@ouroboros-sentinel.dev for an Enterprise Pilot DPA."
        )
    return None


def _scan_edge(edge_url: str, code: str) -> Dict[str, Any]:
    req = urllib.request.Request(
        f"{edge_url.rstrip('/')}/public/scan",
        data=json.dumps({"code": code, "ephemeral": True}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": f"Ouroboros-Sentinel-CLI/{CLIENT_VERSION}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("audit"), dict):
        raise ValueError("Malformed Edge response: missing 'audit' object")
    return data


def run_audit(
    target_path: str,
    output_format: str = "json",
    output_file: Optional[str] = None,
    allow_edge_upload: bool = False,
) -> int:
    consent_err = _check_edge_upload_consent(allow_edge_upload)
    if consent_err:
        print(consent_err, file=sys.stderr)
        return 2

    edge_url = os.environ.get("OUROBOROS_EDGE_URL", DEFAULT_EDGE_URL).strip() or DEFAULT_EDGE_URL
    target = Path(target_path)
    exts = {".py", ".ts", ".tsx", ".js", ".mjs"}
    if target.is_dir():
        paths = sorted(
            p for p in target.rglob("*")
            if p.is_file()
            and p.suffix.lower() in exts
            and ".venv" not in p.parts
            and "node_modules" not in p.parts
            and "__pycache__" not in p.parts
        )
    else:
        paths = [target]

    file_results: List[tuple[str, Dict[str, Any]]] = []
    all_passed = True
    for p in paths:
        src = p.read_text(encoding="utf-8", errors="replace")
        try:
            res = _scan_edge(edge_url, src)
        except Exception as exc:
            print(f"[OUROBOROS CLI ERROR] Edge scan failed for {p}: {exc}", file=sys.stderr)
            return 2
        audit = res["audit"]
        if not audit.get("passed", False):
            all_passed = False
        file_results.append((p.as_posix(), audit))

    if output_format == "sarif":
        payload: Any = build_sarif_report(file_results)
    elif len(file_results) == 1:
        payload = file_results[0][1]
    else:
        payload = {
            "passed": all_passed,
            "files_scanned": len(file_results),
            "reports": {uri: rep for uri, rep in file_results},
        }

    rendered = json.dumps(payload, indent=2)
    if output_file:
        Path(output_file).write_text(rendered, encoding="utf-8")
    else:
        print(rendered)
    return 0 if all_passed else 1


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "audit-mcp-config":
        from .config_auditor import run_audit_mcp_config

        p = argparse.ArgumentParser(
            prog="ouroboros-sentinel audit-mcp-config",
            description="Audit local Cursor / Claude Desktop MCP configs against the Ouroboros Security Index",
        )
        p.add_argument("--config", default=None)
        p.add_argument("--offline", action="store_true")
        pargs = p.parse_args(raw_argv[1:])
        return run_audit_mcp_config(config_path=pargs.config, offline=pargs.offline)

    if raw_argv and raw_argv[0] == "proxy":
        from .proxy import main as proxy_main

        return proxy_main(raw_argv[1:])

    if raw_argv and raw_argv[0] == "verify":
        from .verifier import main as verify_main

        return verify_main(raw_argv[1:])

    if raw_argv and raw_argv[0] == "approve-passport":
        from . import airgap, verifier

        p = argparse.ArgumentParser(prog="ouroboros-sentinel approve-passport")
        p.add_argument("--passport", required=True)
        p.add_argument("--enterprise-priv-jwk", required=True)
        p.add_argument("--approver", action="append", required=True)
        p.add_argument("--risk-class", choices=("low", "medium", "high", "critical"), default="medium")
        p.add_argument("--change-ticket", default="CHG-0001")
        p.add_argument("--min-revocation-sequence", type=int, default=1)
        p.add_argument("--out", required=True)
        pargs = p.parse_args(raw_argv[1:])
        passport = verifier.loads_strict(Path(pargs.passport).read_text(encoding="utf-8"))
        priv_jwk = verifier.loads_strict(Path(pargs.enterprise_priv_jwk).read_text(encoding="utf-8"))
        env_doc = airgap.create_enterprise_approval(
            passport,
            priv_jwk,
            approvers=pargs.approver,
            risk_class=pargs.risk_class,
            change_ticket=pargs.change_ticket,
            minimum_revocation_sequence=pargs.min_revocation_sequence,
        )
        Path(pargs.out).write_text(json.dumps(env_doc, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote enterprise approval envelope to {pargs.out}")
        return 0

    if raw_argv and raw_argv[0] == "airgap-bundle":
        from . import airgap, verifier

        p = argparse.ArgumentParser(prog="ouroboros-sentinel airgap-bundle")
        sub = p.add_subparsers(dest="action", required=True)
        pe = sub.add_parser("export")
        pe.add_argument("--passport", required=True)
        pe.add_argument("--revocations", required=True)
        pe.add_argument("--priv-jwk", required=True)
        pe.add_argument("--enterprise-approval", default=None)
        pe.add_argument("--rules-manifest", default=None)
        pe.add_argument("--artifact", action="append", default=[])
        pe.add_argument("--out", required=True)
        pv = sub.add_parser("verify")
        pv.add_argument("--bundle", required=True)
        pv.add_argument("--jwks", required=True)
        pv.add_argument("--enterprise-key", default=None)
        pv.add_argument("--revocation-state", default=None)
        pv.add_argument("--init-revocation-state", action="store_true")
        pv.add_argument("--freshness-policy", choices=("legacy", "sealed-72h"), default="sealed-72h")
        pv.add_argument("--allow-degraded", action="store_true")
        pv.add_argument("--exit-profile", choices=("legacy", "sealed"), default="sealed")
        pv.add_argument("--monotonic-state-cmd", default=None)
        pv.add_argument("--require-monotonic-witness", action="store_true")
        pv.add_argument("--allow-unwitnessed-local-hwm", action="store_true")
        pv.add_argument("--require-key-roles", action="store_true")
        pargs = p.parse_args(raw_argv[1:])
        if pargs.action == "export":
            priv_jwk = verifier.loads_strict(Path(pargs.priv_jwk).read_text(encoding="utf-8"))
            airgap.export_airgap_bundle(
                Path(pargs.out),
                passport_path=Path(pargs.passport),
                revocations_path=Path(pargs.revocations),
                priv_jwk=priv_jwk,
                enterprise_approval_path=Path(pargs.enterprise_approval) if pargs.enterprise_approval else None,
                rules_manifest_path=Path(pargs.rules_manifest) if pargs.rules_manifest else None,
                artifacts=[Path(a) for a in pargs.artifact],
            )
            print(f"Exported sealed air-gap bundle to {pargs.out}")
            return 0
        req_witness = bool(pargs.require_monotonic_witness or (pargs.exit_profile == "sealed" and not pargs.allow_unwitnessed_local_hwm))
        code, msg = airgap.verify_airgap_bundle(
            Path(pargs.bundle),
            jwks_path=Path(pargs.jwks),
            enterprise_key_path=Path(pargs.enterprise_key) if pargs.enterprise_key else None,
            revocation_state_path=Path(pargs.revocation_state) if pargs.revocation_state else None,
            freshness_policy=pargs.freshness_policy,
            allow_degraded=pargs.allow_degraded,
            exit_profile=pargs.exit_profile,
            init_revocation_state=pargs.init_revocation_state,
            monotonic_state_cmd=shlex.split(pargs.monotonic_state_cmd) if pargs.monotonic_state_cmd else None,
            require_monotonic_witness=req_witness,
            require_key_roles=pargs.require_key_roles,
        )
        print(msg)
        return code

    if raw_argv and raw_argv[0] == "verify-promotion":
        from . import airgap, verifier

        p = argparse.ArgumentParser(prog="ouroboros-sentinel verify-promotion")
        p.add_argument("--candidate", required=True)
        p.add_argument("--current", default=None)
        p.add_argument("--enterprise-key", required=True)
        p.add_argument("--break-glass", default=None)
        p.add_argument("--state-out", default=None)
        p.add_argument("--init-promotion", action="store_true")
        p.add_argument("--monotonic-state-cmd", default=None)
        p.add_argument("--require-monotonic-witness", action="store_true")
        p.add_argument("--allow-unwitnessed-local-hwm", action="store_true")
        p.add_argument("--require-key-roles", action="store_true")
        p.add_argument("--slots-dir", default=None)
        p.add_argument("--active-link", default=None)
        p.add_argument("--healthcheck-cmd", default=None)
        p.add_argument("--state-only", action="store_true", help="Explicitly allow state-only verification without A/B slot switch (disallowed under --sealed)")
        p.add_argument("--sealed", action="store_true", help="Require full A/B slot switch and healthcheck")
        pargs = p.parse_args(raw_argv[1:])
        if not pargs.state_only and not (pargs.slots_dir and pargs.active_link and pargs.healthcheck_cmd):
            print("SEALED_POLICY_VIOLATION: verify-promotion requires --slots-dir, --active-link, and --healthcheck-cmd (or pass --state-only)")
            return 16
        cand = verifier.loads_strict(Path(pargs.candidate).read_text(encoding="utf-8"))
        cur = verifier.loads_strict(Path(pargs.current).read_text(encoding="utf-8")) if pargs.current and Path(pargs.current).exists() else None
        ent_raw = verifier.loads_strict(Path(pargs.enterprise_key).read_text(encoding="utf-8"))
        ent_jwks = {"keys": [ent_raw]} if (isinstance(ent_raw, dict) and "keys" not in ent_raw) else ent_raw
        bg = verifier.loads_strict(Path(pargs.break_glass).read_text(encoding="utf-8")) if pargs.break_glass else None
        code, msg = airgap.verify_promotion_transition(
            cand,
            cur if (cur and "payloadType" not in cur) else None,
            enterprise_jwks=ent_jwks,
            candidate_envelope=cand if "payloadType" in cand else None,
            current_envelope=cur if (cur and "payloadType" in cur) else None,
            break_glass_envelope=bg,
            state_out_path=Path(pargs.state_out) if pargs.state_out else None,
            init_promotion=pargs.init_promotion,
            monotonic_state_cmd=shlex.split(pargs.monotonic_state_cmd) if pargs.monotonic_state_cmd else None,
            require_monotonic_witness=pargs.require_monotonic_witness,
            require_key_roles=pargs.require_key_roles,
            slots_dir=Path(pargs.slots_dir) if pargs.slots_dir else None,
            active_link=Path(pargs.active_link) if pargs.active_link else None,
            healthcheck_cmd=shlex.split(pargs.healthcheck_cmd) if pargs.healthcheck_cmd else None,
            state_only=pargs.state_only,
            sealed=pargs.sealed,
            allow_unwitnessed_local_hwm=pargs.allow_unwitnessed_local_hwm,
        )
        print(msg)
        return code

    if raw_argv and raw_argv[0] == "sign-runtime-evidence":
        from . import airgap, verifier

        p = argparse.ArgumentParser(prog="ouroboros-sentinel sign-runtime-evidence")
        p.add_argument("--enterprise-priv-jwk", required=True)
        p.add_argument("--oci-digest", required=True)
        p.add_argument("--peer-uid", type=int, required=True)
        p.add_argument("--container-id", required=True)
        p.add_argument("--socket-path", default="/run/mcp/backend.sock")
        p.add_argument("--out", required=True)
        pargs = p.parse_args(raw_argv[1:])
        priv_jwk = verifier.loads_strict(Path(pargs.enterprise_priv_jwk).read_text(encoding="utf-8"))
        env_doc = airgap.create_runtime_evidence_attestation(
            priv_jwk,
            oci_digest=pargs.oci_digest,
            peer_uid=pargs.peer_uid,
            container_id=pargs.container_id,
            socket_path=pargs.socket_path,
        )
        Path(pargs.out).write_text(json.dumps(env_doc, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote DSSE runtime evidence attestation to {pargs.out}")
        return 0

    if raw_argv and raw_argv[0] == "export-github-allowlist":
        from . import verifier

        p = argparse.ArgumentParser(prog="ouroboros-sentinel export-github-allowlist")
        p.add_argument("--passport", action="append", required=True, help="Verified DSSE passport JSON path (repeatable)")
        p.add_argument("--jwks", required=True, help="Local JWKS JSON path")
        p.add_argument("--revocations", default=None, help="Local revocations.json path (required in sealed mode)")
        p.add_argument("--enterprise-key", default=None, help="Enterprise IAK JWK/JWKS JSON path (required in sealed mode)")
        p.add_argument("--enterprise-approval", action="append", default=[], help="Enterprise approval DSSE JSON path (repeatable)")
        p.add_argument("--revocation-state", default=None, help="Persistent revocation HWM JSON path (required in sealed mode)")
        p.add_argument("--init-revocation-state", action="store_true")
        p.add_argument("--monotonic-state-cmd", default=None)
        p.add_argument("--require-monotonic-witness", action="store_true")
        p.add_argument("--allow-unwitnessed-local-hwm", action="store_true")
        p.add_argument("--require-key-roles", action="store_true")
        p.add_argument("--rules-manifest", default=None)
        p.add_argument("--sealed", action="store_true", help="Enforce full OS-SEALED-01 policy (default)")
        p.add_argument("--exit-profile", choices=("legacy", "sealed"), default="sealed")
        p.add_argument("--freshness-policy", choices=("legacy", "sealed-72h"), default="sealed-72h")
        p.add_argument("--allow-degraded", action="store_true")
        p.add_argument("--allow-missing-revocations", action="store_true")
        p.add_argument("--out", default=None, help="Optional output file path")
        pargs = p.parse_args(raw_argv[1:])

        eff_profile = "sealed" if pargs.sealed else pargs.exit_profile
        eff_freshness = "sealed-72h" if eff_profile == "sealed" else pargs.freshness_policy
        jwks = verifier.loads_strict(Path(pargs.jwks).read_text(encoding="utf-8"))
        revs = verifier.loads_strict(Path(pargs.revocations).read_text(encoding="utf-8")) if pargs.revocations else None
        ent_raw = verifier.loads_strict(Path(pargs.enterprise_key).read_text(encoding="utf-8")) if pargs.enterprise_key else None
        ent_jwks = ({"keys": [ent_raw]} if (isinstance(ent_raw, dict) and "keys" not in ent_raw) else ent_raw)
        rules_manifest = verifier.loads_strict(Path(pargs.rules_manifest).read_text(encoding="utf-8")) if pargs.rules_manifest else None
        approvals = [verifier.loads_strict(Path(ap).read_text(encoding="utf-8")) for ap in pargs.enterprise_approval]
        approvals_by_pae: dict[str, dict[str, Any]] = {}
        for ap_obj in approvals:
            try:
                ap_stmt = verifier.loads_strict(base64.b64decode(ap_obj["payload"], validate=True).decode("utf-8"))
                ap_subjs = ap_stmt.get("subject") or []
                ap_sha = str(((ap_subjs[0] or {}).get("digest") or {}).get("sha256") or "").strip().lower().removeprefix("0x")
                if ap_sha:
                    approvals_by_pae[ap_sha] = ap_obj
            except Exception:
                pass

        entries = []
        for idx, pp in enumerate(pargs.passport):
            bundle = verifier.loads_strict(Path(pp).read_text(encoding="utf-8"))
            ent_app = None
            if approvals:
                try:
                    pae_bytes = verifier.dsse_pae(str(bundle["payloadType"]), base64.b64decode(bundle["payload"], validate=True))
                    pae_sha = hashlib.sha256(pae_bytes).hexdigest()
                    ent_app = approvals_by_pae.get(pae_sha)
                except Exception:
                    ent_app = None
                if ent_app is None and idx < len(approvals):
                    ent_app = approvals[idx]
            code, msg, stmt = verifier.verify_bundle(
                bundle,
                jwks,
                revs,
                allow_missing_revocations=(False if eff_profile == "sealed" else (revs is None or pargs.allow_missing_revocations)),
                enterprise_jwks=ent_jwks,
                enterprise_approval=ent_app,
                revocation_state_path=Path(pargs.revocation_state) if pargs.revocation_state else None,
                init_revocation_state=pargs.init_revocation_state,
                freshness_policy=eff_freshness,
                allow_degraded=pargs.allow_degraded,
                exit_profile=eff_profile,
                rules_manifest=rules_manifest,
                monotonic_state_cmd=shlex.split(pargs.monotonic_state_cmd) if pargs.monotonic_state_cmd else None,
                require_monotonic_witness=bool(pargs.require_monotonic_witness or (eff_profile == "sealed" and not pargs.allow_unwitnessed_local_hwm)),
                require_key_roles=pargs.require_key_roles,
            )
            if code != 0 or not stmt:
                sys.stderr.write(f"Rejected {pp}: {msg}\n")
                return code or 16
            pred = stmt.get("predicate") or {}
            subjs = stmt.get("subject") or []
            dig = (subjs[0].get("digest") or {}) if subjs and isinstance(subjs[0], dict) else {}
            entries.append({
                "name": pred.get("repository"),
                "repository": f"https://github.com/{pred.get('repository')}",
                "nonce": pred.get("nonce"),
                "commitSha": dig.get("gitCommit") or pred.get("git_commit"),
                "ouroborosTreeSha256": dig.get("ouroboros_tree_v1"),
                "expiresAt": pred.get("expires_at"),
            })
        if eff_profile == "sealed":
            profile_label = "OS-SEALED-01" if pargs.monotonic_state_cmd else "local-hwm-non-sealed"
        else:
            profile_label = "vendor-only-non-sealed"
        out_txt = json.dumps(
            {
                "schema": "ouroboros.github-mcp-allowlist.v1",
                "assuranceProfile": profile_label,
                "allowedMcpServers": entries,
            },
            indent=2,
        ) + "\n"
        if pargs.out:
            Path(pargs.out).write_text(out_txt, encoding="utf-8")
        else:
            print(out_txt, end="")
        return 0

    parser = argparse.ArgumentParser(
        prog="ouroboros-sentinel",
        description="Ouroboros Sentinel Thin Edge Security CLI & MCP Client",
    )
    parser.add_argument(
        "--audit", metavar="PATH", help="Audit a Python/TS/JS file or directory via the Edge Oracle"
    )
    parser.add_argument(
        "--allow-edge-upload",
        action="store_true",
        help="Confirm TLS 1.3 upload of target source files to api.ouroboros-sentinel.dev (0s retention)",
    )
    parser.add_argument(
        "--format",
        choices=("json", "sarif"),
        default="json",
        help="Output format for --audit (default: json; use sarif for GitHub Code Scanning)",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        default=None,
        help="Optional output file path for --audit results",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Start the MCP server (stdio by default, or HTTP/UDS when --listen is provided)",
    )
    parser.add_argument(
        "--listen",
        default=None,
        help="Listen on HOST:PORT or unix:///path for Streamable HTTP/UDS MCP mode (use with --mcp)",
    )
    parser.add_argument(
        "--healthcheck-uds",
        metavar="SOCK_PATH",
        default=None,
        help="Probe a local AF_UNIX MCP server socket GET /health and exit 0 if healthy",
    )
    args = parser.parse_args(argv)

    if args.healthcheck_uds:
        from .mcp_server import check_uds_health
        return check_uds_health(args.healthcheck_uds)

    if args.mcp:
        from .mcp_server import main as mcp_main
        mcp_argv = ["--listen", args.listen] if args.listen else []
        return mcp_main(mcp_argv)

    if args.audit:
        return run_audit(
            args.audit,
            output_format=args.format,
            output_file=args.output,
            allow_edge_upload=args.allow_edge_upload,
        )

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
