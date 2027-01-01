"""OWASP Agentic Top 10, SOC 2 & NIST AI RMF Compliance Evidence Pack Generator.

Maps Ouroboros Sentinel static AST/CWE, IDE config, and runtime firewall findings
directly to audit-ready compliance controls with offline ES256 JWKS provenance.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Dict, List, Sequence

JWKS_URL = "https://sentinel.ouroboros-sentinel.workers.dev/.well-known/jwks.json"
TRUST_URL = "https://sentinel.ouroboros-sentinel.workers.dev/.well-known/ouroboros-trust.json"

CONTROL_CATALOG: Dict[str, Dict[str, Any]] = {
    "ASI01": {
        "name": "Agent Goal Hijack & Indirect Prompt Injection",
        "soc2": ["CC6.1", "CC7.2"],
        "nist_ai_rmf": "MEASURE 2.6",
        "rules": ["MCP-POISON"],
    },
    "ASI02": {
        "name": "Tool Misuse, Shell Injection & SSRF",
        "soc2": ["CC6.6", "CC7.1"],
        "nist_ai_rmf": "MANAGE 2.4",
        "rules": ["CWE-78", "CWE-22", "CWE-918", "CWE-89"],
    },
    "ASI03": {
        "name": "Identity, Authorization & Privilege Abuse",
        "soc2": ["CC6.1", "CC6.3"],
        "nist_ai_rmf": "GOVERN 1.7",
        "rules": ["CWE-862", "CWE-639"],
    },
    "ASI04": {
        "name": "Agentic Supply Chain & Post-Install Rug-Pulls",
        "soc2": ["CC8.1", "CC7.1"],
        "nist_ai_rmf": "MAP 5.1",
        "rules": ["MCP-UNPINNED", "INDEX-FAIL", "LETHAL-TRIFECTA"],
    },
    "ASI05": {
        "name": "Unexpected Dynamic Code Execution & Deserialization",
        "soc2": ["CC6.6", "CC8.1"],
        "nist_ai_rmf": "MEASURE 2.6",
        "rules": ["CWE-94", "CWE-502", "AST-SYNTAX"],
    },
    "ASI06": {
        "name": "Sensitive Data & Credential Exfiltration (DLP)",
        "soc2": ["CC6.7", "CC6.1"],
        "nist_ai_rmf": "MANAGE 2.4",
        "rules": ["CWE-798"],
    },
}


def build_owasp_agentic_bundle(
    target: str,
    findings: Sequence[Dict[str, Any]],
    engine_version: str = "3.10.0",
) -> Dict[str, Any]:
    """Build an audit-ready OWASP Agentic Top 10 / SOC 2 / NIST AI RMF evidence bundle."""
    normalized: List[Dict[str, Any]] = []
    for f in findings:
        if isinstance(f, dict):
            normalized.append(
                {
                    "cwe_id": str(f.get("cwe_id", "UNKNOWN")),
                    "severity": str(f.get("severity", "HIGH")).upper(),
                    "message": str(f.get("message", "")),
                    "lineno": f.get("lineno"),
                    "server": f.get("server"),
                }
            )
        else:
            normalized.append(
                {
                    "cwe_id": str(getattr(f, "cwe_id", "UNKNOWN")),
                    "severity": str(getattr(f, "severity", "HIGH")).upper(),
                    "message": str(getattr(f, "message", "")),
                    "lineno": getattr(f, "lineno", None),
                    "server": None,
                }
            )

    controls_out: List[Dict[str, Any]] = []
    failed_controls = 0
    for ctrl_id, meta in CONTROL_CATALOG.items():
        matched = [f for f in normalized if f["cwe_id"] in meta["rules"]]
        blocking = [f for f in matched if f["severity"] in ("CRITICAL", "HIGH")]
        status = "FAIL" if blocking else ("WARN" if matched else "PASS")
        if status == "FAIL":
            failed_controls += 1
        controls_out.append(
            {
                "control_id": ctrl_id,
                "name": meta["name"],
                "status": status,
                "soc2_criteria": meta["soc2"],
                "nist_ai_rmf": meta["nist_ai_rmf"],
                "mapped_rules": meta["rules"],
                "findings_count": len(matched),
                "findings": matched,
            }
        )

    mapped_cwes = {rule for meta in CONTROL_CATALOG.values() for rule in meta["rules"]}
    unmapped_blocking = [
        f for f in normalized if f["cwe_id"] not in mapped_cwes and f["severity"] in ("CRITICAL", "HIGH")
    ]
    overall_fail = failed_controls > 0 or len(unmapped_blocking) > 0

    bundle_core = {
        "schema": "ouroboros-compliance-pack/v1",
        "framework": "owasp-agentic-top10-2026",
        "secondary_frameworks": ["SOC2-TSC", "NIST-AI-RMF"],
        "target": target,
        "engine_version": engine_version,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "overall_status": "FAIL" if overall_fail else "PASS",
        "controls_passed": sum(1 for c in controls_out if c["status"] == "PASS"),
        "controls_warn": sum(1 for c in controls_out if c["status"] == "WARN"),
        "controls_failed": failed_controls,
        "unmapped_blocking_findings": len(unmapped_blocking),
        "controls": controls_out,
        "verification": {
            "offline_jwks_url": JWKS_URL,
            "trust_manifest_url": TRUST_URL,
            "signing_alg": "ES256",
        },
    }
    canonical = json.dumps(bundle_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    bundle_core["evidence_sha256"] = "0x" + hashlib.sha256(canonical).hexdigest()
    return bundle_core
