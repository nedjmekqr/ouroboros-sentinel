#!/usr/bin/env python3
"""Air-gap bundle exporter/verifier, Enterprise Approval signer & A/B Promotion State verifier.

Implements OS-SEALED-01 primitives with zero external dependencies (ES256 signing uses
`cryptography` or an external `--signer-cmd` HSM hook; verification is 100% pure-stdlib
capable via `verifier.py`).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
import unicodedata
from typing import Any

from . import verifier

MAX_BUNDLE_FILES = 128
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign_es256_p256(pae: bytes, priv_jwk: dict[str, Any] | None = None, signer_cmd: list[str] | None = None) -> bytes:
    if signer_cmd:
        proc = subprocess.run(signer_cmd, input=pae, capture_output=True, check=False)
        if proc.returncode != 0 or len(proc.stdout) != 64:
            raise RuntimeError(f"External signer failed (rc={proc.returncode}, len={len(proc.stdout)})")
        return proc.stdout
    if not priv_jwk:
        raise ValueError("Provide a private P-256 JWK or --signer-cmd")
    try:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils
    except Exception as exc:
        raise RuntimeError("ES256 signing requires `cryptography` or an external `--signer-cmd` HSM hook") from exc

    d_int = int.from_bytes(verifier._b64u_decode(priv_jwk["d"]), "big")
    qx = int.from_bytes(verifier._b64u_decode(priv_jwk["x"]), "big")
    qy = int.from_bytes(verifier._b64u_decode(priv_jwk["y"]), "big")
    priv = ec.EllipticCurvePrivateNumbers(d_int, ec.EllipticCurvePublicNumbers(qx, qy, ec.SECP256R1())).private_key()
    der_sig = priv.sign(pae, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_sig)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sign_dsse_envelope(
    payload_type: str,
    statement: dict[str, Any],
    priv_jwk: dict[str, Any] | None = None,
    kid: str = "",
    signer_cmd: list[str] | None = None,
) -> dict[str, Any]:
    payload_bytes = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pae = verifier.dsse_pae(payload_type, payload_bytes)
    sig_raw = _sign_es256_p256(pae, priv_jwk=priv_jwk, signer_cmd=signer_cmd)
    key_id = kid or (str(priv_jwk.get("kid") or "") if priv_jwk else "enterprise-iak-1")
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{"keyid": key_id, "sig": base64.b64encode(sig_raw).decode("ascii")}],
    }


def create_enterprise_approval(
    passport_bundle: dict[str, Any],
    priv_jwk: dict[str, Any] | None,
    *,
    approvers: list[str],
    risk_class: str = "medium",
    change_ticket: str = "CHG-0001",
    environment_id: str = "prod-airgap",
    authorization_sequence: int = 1,
    minimum_revocation_sequence: int = 1,
    validity_hours: float = 720.0,
    now: float | None = None,
    signer_cmd: list[str] | None = None,
    kid: str = "",
) -> dict[str, Any]:
    """Create a Dual-Trust Enterprise Deployment Approval DSSE envelope bound to vendor PAE & sig."""
    if type(minimum_revocation_sequence) is not int or minimum_revocation_sequence < 0:
        raise ValueError("minimum_revocation_sequence must be a non-negative integer")
    now_ts = int(time.time() if now is None else now)
    pt = str(passport_bundle["payloadType"])
    pbytes = base64.b64decode(passport_bundle["payload"], validate=True)
    v_stmt = verifier.loads_strict(pbytes.decode("utf-8"))
    v_pred = v_stmt.get("predicate") or {}
    v_sig = base64.b64decode(passport_bundle["signatures"][0]["sig"], validate=True)
    pae_sha = hashlib.sha256(verifier.dsse_pae(pt, pbytes)).hexdigest()
    sig_sha = hashlib.sha256(v_sig).hexdigest()

    approval_stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": f"ouroboros:passport:{v_pred.get('repository')}",
                "digest": {"sha256": pae_sha},
            }
        ],
        "predicateType": "https://ouroboros-sentinel.dev/schemas/enterprise-approval/v1",
        "predicate": {
            "schema_version": "1.0",
            "environment_id": environment_id,
            "authorization_sequence": int(authorization_sequence),
            "repository": v_pred.get("repository"),
            "vendor_nonce": v_pred.get("nonce"),
            "vendor_signature_sha256": sig_sha,
            "approvers": list(approvers),
            "risk_class": risk_class,
            "change_ticket": change_ticket,
            "minimum_revocation_sequence": int(minimum_revocation_sequence),
            "not_before": now_ts - 60,
            "not_after": now_ts + int(validity_hours * 3600),
        },
    }
    return sign_dsse_envelope(
        "application/vnd.in-toto+json",
        approval_stmt,
        priv_jwk=priv_jwk,
        kid=kid,
        signer_cmd=signer_cmd,
    )


def _normalize_rel_path(raw: str) -> str:
    if not raw or "\\" in raw or raw.startswith("/") or "\x00" in raw:
        raise ValueError(f"Unsafe bundle path rejected: {raw!r}")
    s = raw
    while s.startswith("./"):
        s = s[2:]
    norm = unicodedata.normalize("NFC", s.lstrip("/"))
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Traversal bundle path rejected: {raw!r}")
    return "/".join(parts)


def export_airgap_bundle(
    out_tar_gz: Path,
    *,
    passport_path: Path,
    revocations_path: Path,
    priv_jwk: dict[str, Any] | None,
    enterprise_approval_path: Path | None = None,
    rules_manifest_path: Path | None = None,
    artifacts: list[Path] | None = None,
    signer_cmd: list[str] | None = None,
    kid: str = "",
) -> dict[str, Any]:
    """Package passport + revocations + optional approval/artifacts into a signed .osb.tar.gz."""
    files: dict[str, bytes] = {
        "passport.dsse.json": passport_path.read_bytes(),
        "revocations.json": revocations_path.read_bytes(),
    }
    roles: dict[str, str] = {
        "passport.dsse.json": "passport",
        "revocations.json": "revocations",
    }
    if enterprise_approval_path:
        files["enterprise-approval.dsse.json"] = enterprise_approval_path.read_bytes()
        roles["enterprise-approval.dsse.json"] = "enterprise_approval"
    if rules_manifest_path:
        rm_name = "rules-manifest.dsse.json" if rules_manifest_path.name.endswith(".dsse.json") else "rules-manifest.json"
        files[rm_name] = rules_manifest_path.read_bytes()
        roles[rm_name] = "rules_manifest"
    for art in artifacts or []:
        rel = f"artifacts/{art.name}"
        files[rel] = art.read_bytes()
        roles[rel] = "artifact"

    entries = [
        {
            "path": rel,
            "role": roles[rel],
            "size": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
        }
        for rel, blob in sorted(files.items())
    ]
    manifest_stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": e["path"], "digest": {"sha256": e["sha256"]}} for e in entries],
        "predicateType": "https://ouroboros-sentinel.dev/schemas/airgap-bundle/v1",
        "predicate": {
            "schema_version": "1.0",
            "created_at": int(time.time()),
            "files": entries,
        },
    }
    manifest_dsse = sign_dsse_envelope(
        "application/vnd.in-toto+json",
        manifest_stmt,
        priv_jwk=priv_jwk,
        kid=kid,
        signer_cmd=signer_cmd,
    )
    all_files = dict(files)
    all_files["manifest.dsse.json"] = (json.dumps(manifest_dsse, indent=2, sort_keys=True) + "\n").encode("utf-8")

    out_tar_gz.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out_tar_gz, "w:gz") as tf:
        for rel, blob in sorted(all_files.items()):
            ti = tarfile.TarInfo(name=rel)
            ti.size = len(blob)
            ti.mode = 0o444
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(blob))
    return manifest_dsse


def verify_airgap_bundle(
    bundle_path: Path,
    *,
    jwks_path: Path,
    enterprise_key_path: Path | None = None,
    revocation_state_path: Path | None = None,
    freshness_policy: str = "sealed-72h",
    allow_degraded: bool = False,
    exit_profile: str = "sealed",
    now: float | None = None,
    init_revocation_state: bool = False,
    monotonic_state_cmd: list[str] | None = None,
    require_monotonic_witness: bool = False,
    require_key_roles: bool = False,
) -> tuple[int, str]:
    """Verify a .osb.tar.gz (or directory) air-gap bundle strictly in memory without extractall()."""
    if require_monotonic_witness and not monotonic_state_cmd:
        return 22, "STATE_MONOTONIC_WITNESS_REQUIRED: --require-monotonic-witness requires --monotonic-state-cmd"
    try:
        jwks = verifier.loads_strict(jwks_path.read_text(encoding="utf-8"))
        ent_jwks = None
        if enterprise_key_path:
            raw_ek = verifier.loads_strict(enterprise_key_path.read_text(encoding="utf-8"))
            ent_jwks = {"keys": [raw_ek]} if (isinstance(raw_ek, dict) and "keys" not in raw_ek) else raw_ek
    except Exception as exc:
        return (10 if exit_profile == "sealed" else 2), f"SCHEMA_OR_SERIALIZATION_INVALID: {exc}"

    raw_files: dict[str, bytes] = {}
    lower_seen: set[str] = set()
    total_bytes = 0
    try:
        if bundle_path.is_dir():
            for p in sorted(bundle_path.rglob("*")):
                if p.is_symlink():
                    return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: symlink {p}"
                if not p.is_file():
                    continue
                rel = _normalize_rel_path(p.relative_to(bundle_path).as_posix())
                if rel.lower() in lower_seen:
                    return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: case collision {rel}"
                lower_seen.add(rel.lower())
                blob = p.read_bytes()
                total_bytes += len(blob)
                if len(raw_files) + 1 > MAX_BUNDLE_FILES or total_bytes > MAX_BUNDLE_BYTES:
                    return (24 if exit_profile == "sealed" else 2), "ARCHIVE_SAFETY_VIOLATION: bundle size/count limit exceeded"
                raw_files[rel] = blob
        else:
            with tarfile.open(bundle_path, "r:gz") as tf:
                for m in tf.getmembers():
                    if not m.isfile() or m.issym() or m.islnk():
                        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: non-regular member {m.name}"
                    rel = _normalize_rel_path(m.name)
                    if rel.lower() in lower_seen:
                        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: duplicate/case collision {rel}"
                    lower_seen.add(rel.lower())
                    if m.size < 0 or len(raw_files) + 1 > MAX_BUNDLE_FILES or total_bytes + m.size > MAX_BUNDLE_BYTES:
                        return (24 if exit_profile == "sealed" else 2), "ARCHIVE_SAFETY_VIOLATION: bundle size/count limit exceeded"
                    ef = tf.extractfile(m)
                    if ef is None:
                        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: unreadable {rel}"
                    blob = ef.read(MAX_BUNDLE_BYTES + 1)
                    if len(blob) != m.size or total_bytes + len(blob) > MAX_BUNDLE_BYTES:
                        return (24 if exit_profile == "sealed" else 2), "ARCHIVE_SAFETY_VIOLATION: size mismatch or tarbomb"
                    total_bytes += len(blob)
                    raw_files[rel] = blob
    except Exception as exc:
        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: {exc}"

    if "manifest.dsse.json" not in raw_files:
        return (10 if exit_profile == "sealed" else 2), "SCHEMA_OR_SERIALIZATION_INVALID: missing manifest.dsse.json"

    try:
        manifest_dsse = verifier.loads_strict(raw_files["manifest.dsse.json"].decode("utf-8"))
    except Exception as exc:
        return (10 if exit_profile == "sealed" else 2), f"SCHEMA_OR_SERIALIZATION_INVALID: {exc}"

    if exit_profile == "sealed" and ent_jwks is None:
        return 23, "ENTERPRISE_APPROVAL_REQUIRED: sealed air-gap verification requires --enterprise-key"
    manifest_trust = ent_jwks if ent_jwks is not None else jwks
    manifest_role = "enterprise_approval" if ent_jwks is not None else "vendor_attestation"
    ok, err, m_stmt, _, _, m_kid, _ = verifier.verify_dsse_envelope(
        manifest_dsse,
        manifest_trust,
        expected_role=manifest_role,
        require_role=require_key_roles,
    )
    if not ok or m_stmt is None:
        return (11 if exit_profile == "sealed" else 2), f"MANIFEST_SIGNATURE_INVALID: {err}"
    if m_stmt.get("predicateType") != "https://ouroboros-sentinel.dev/schemas/airgap-bundle/v1":
        return (10 if exit_profile == "sealed" else 2), "SCHEMA_OR_SERIALIZATION_INVALID: unexpected air-gap manifest predicateType"

    m_files = ((m_stmt.get("predicate") or {}).get("files")) or []
    declared_paths = set()
    for entry in m_files:
        rel = _normalize_rel_path(str(entry["path"]))
        declared_paths.add(rel)
        if rel not in raw_files:
            return (14 if exit_profile == "sealed" else 5), f"ARTIFACT_MISMATCH: missing declared file {rel}"
        blob = raw_files[rel]
        if len(blob) != int(entry["size"]) or hashlib.sha256(blob).hexdigest() != str(entry["sha256"]):
            return (14 if exit_profile == "sealed" else 5), f"ARTIFACT_MISMATCH: digest/size mismatch on {rel}"

    extra = set(raw_files.keys()) - declared_paths - {"manifest.dsse.json"}
    if extra:
        return (24 if exit_profile == "sealed" else 2), f"ARCHIVE_SAFETY_VIOLATION: unlisted files {sorted(extra)}"

    if "passport.dsse.json" not in raw_files or "revocations.json" not in raw_files:
        return (20 if exit_profile == "sealed" else 2), "INCOMPLETE_PROVENANCE: passport.dsse.json and revocations.json required"

    if "rules-manifest.json" in raw_files and "rules-manifest.dsse.json" in raw_files:
        return (24 if exit_profile == "sealed" else 2), "ARCHIVE_SAFETY_VIOLATION: duplicate rules-manifest.json and rules-manifest.dsse.json"

    try:
        passport = verifier.loads_strict(raw_files["passport.dsse.json"].decode("utf-8"))
        revocations = verifier.loads_strict(raw_files["revocations.json"].decode("utf-8"))
        ent_approval = (
            verifier.loads_strict(raw_files["enterprise-approval.dsse.json"].decode("utf-8"))
            if "enterprise-approval.dsse.json" in raw_files
            else None
        )
        if "rules-manifest.dsse.json" in raw_files:
            rules_manifest = verifier.loads_strict(raw_files["rules-manifest.dsse.json"].decode("utf-8"))
        elif "rules-manifest.json" in raw_files:
            rules_manifest = verifier.loads_strict(raw_files["rules-manifest.json"].decode("utf-8"))
        else:
            rules_manifest = None
    except Exception as exc:
        return (10 if exit_profile == "sealed" else 2), f"SCHEMA_OR_SERIALIZATION_INVALID: {exc}"

    if exit_profile == "sealed" and ent_approval is None:
        return 23, "ENTERPRISE_APPROVAL_REQUIRED: sealed air-gap bundle missing enterprise-approval.dsse.json"
    if exit_profile == "sealed":
        freshness_policy = "sealed-72h"
        if revocation_state_path is None:
            return 22, "STATE_MISSING: sealed air-gap verification requires --revocation-state"

    if m_kid:
        for rk in revocations.get("revoked_kids") or []:
            if isinstance(rk, dict) and rk.get("kid") == m_kid:
                return (13 if exit_profile == "sealed" else 4), f"REVOKED: manifest signing key '{m_kid}' is revoked"

    code, msg, stmt = verifier.verify_bundle(
        passport,
        jwks,
        revocations,
        now=now,
        enterprise_jwks=ent_jwks,
        enterprise_approval=ent_approval,
        revocation_state_path=revocation_state_path,
        freshness_policy=freshness_policy,
        allow_degraded=allow_degraded,
        exit_profile=exit_profile,
        init_revocation_state=init_revocation_state,
        rules_manifest=rules_manifest,
        monotonic_state_cmd=monotonic_state_cmd,
        require_monotonic_witness=require_monotonic_witness,
        require_key_roles=require_key_roles,
    )
    if code != 0 or stmt is None:
        return code, msg

    # Bind every bundled artifact under artifacts/* to a passport subject digest
    bound_digests: set[str] = set()
    for s in stmt.get("subject") or []:
        if isinstance(s, dict) and isinstance(s.get("digest"), dict):
            for v in s["digest"].values():
                bound_digests.add(str(v).lower().removeprefix("sha256:").removeprefix("0x"))
    for rel, blob in raw_files.items():
        if rel.startswith("artifacts/"):
            a256 = hashlib.sha256(blob).hexdigest()
            a512 = hashlib.sha512(blob).hexdigest()
            if a256 not in bound_digests and a512 not in bound_digests:
                return (14 if exit_profile == "sealed" else 5), f"ARTIFACT_MISMATCH: bundled artifact {rel} not bound in passport subjects"
    return code, msg


def _verify_multi_sig_dsse(
    envelope: dict[str, Any],
    jwks: dict[str, Any],
    *,
    min_distinct_kids: int = 2,
    revoked_kids: set[str] | None = None,
    require_key_roles: bool = False,
) -> tuple[bool, str, dict[str, Any] | None]:
    if not isinstance(envelope, dict) or not isinstance(jwks, dict):
        return False, "malformed DSSE or JWKS", None
    keys_by_kid, jwks_err, _ = verifier._index_jwks_strict(
        jwks,
        expected_role="break_glass",
        require_role=require_key_roles,
    )
    if keys_by_kid is None:
        return False, jwks_err, None
    pt = envelope.get("payloadType")
    pb64 = envelope.get("payload")
    sigs = envelope.get("signatures") or []
    if pt != "application/vnd.in-toto+json" or not isinstance(pb64, str) or not isinstance(sigs, list):
        return False, "invalid DSSE payloadType or signatures", None
    try:
        pbytes = base64.b64decode(pb64, validate=True)
        stmt = verifier.loads_strict(pbytes.decode("utf-8"))
    except Exception as exc:
        return False, f"invalid DSSE payload: {exc}", None
    pae = verifier.dsse_pae(pt, pbytes)
    valid_kids: set[str] = set()
    valid_coords: set[tuple[int, int]] = set()
    revoked = revoked_kids or set()
    for entry in sigs:
        if not isinstance(entry, dict):
            continue
        kid = str(entry.get("keyid") or "")
        if not kid or kid in revoked:
            continue
        jwk = keys_by_kid.get(kid)
        if not jwk or not verifier._valid_p256_jwk(jwk):
            continue
        qx = verifier._decode_jwk_coord(jwk.get("x"))
        qy = verifier._decode_jwk_coord(jwk.get("y"))
        if qx is None or qy is None:
            continue
        try:
            raw_sig = base64.b64decode(entry["sig"], validate=True)
        except Exception:
            continue
        if verifier.verify_es256(pae, raw_sig, jwk):
            valid_kids.add(kid)
            valid_coords.add((qx, qy))
    if len(valid_kids) < min_distinct_kids or len(valid_coords) < min_distinct_kids:
        return False, f"requires {min_distinct_kids} distinct cryptographic key signatures (got {len(valid_coords)} keys / {len(valid_kids)} kids)", None
    return True, "OK", stmt


def _restore_active_slot_link(
    active_link: Path,
    *,
    installed_target: Path,
    previous_target: str | None,
) -> None:
    """Restore the exact pre-promotion active-link state after a failed commit.

    ``previous_target is None`` means the active link did not exist before this
    promotion. In that case rollback removes the newly installed symlink rather
    than leaving the failed candidate active.
    """
    if not active_link.is_symlink():
        raise RuntimeError("active-link changed or disappeared before rollback")
    if os.readlink(active_link) != str(installed_target):
        raise RuntimeError("active-link target changed before rollback; refusing to overwrite it")

    if previous_target is None:
        active_link.unlink()
        verifier._fsync_parent_dir(active_link)
        return

    rollback_link = active_link.parent / (
        f".{active_link.name}.rollback.{os.getpid()}.{time.time_ns()}"
    )
    try:
        os.symlink(previous_target, str(rollback_link), target_is_directory=True)
        os.replace(str(rollback_link), str(active_link))
        verifier._fsync_parent_dir(active_link)
    finally:
        rollback_link.unlink(missing_ok=True)


def _restore_state_file(state_path: Path, previous_bytes: bytes | None) -> None:
    """Restore pre-promotion state_out bytes or unlink if this was a first-time install."""
    verifier._restore_raw_bytes_atomic(state_path, previous_bytes)


def _read_promotion_witness(cmd: list[str]) -> tuple[bool, dict[str, Any], str]:
    """Read and strictly validate all 6 monotonic fields from promotion witness command."""
    empty_w: dict[str, Any] = {
        "promotion_sequence": 0,
        "release_sequence": 0,
        "approval_sequence": 0,
        "minimum_permitted_release_sequence": 0,
        "last_revocation_sequence": 0,
        "used_break_glass_ids": [],
    }
    try:
        hw_proc = subprocess.run([*cmd, "read"], capture_output=True, text=True, timeout=15, check=False)
    except Exception as exc:
        return False, empty_w, f"STATE_MONOTONIC_CMD_FAILED: {exc}"
    if hw_proc.returncode != 0:
        return False, empty_w, f"STATE_MONOTONIC_CMD_FAILED: read exited {hw_proc.returncode}: {hw_proc.stderr.strip()}"
    hw_out = hw_proc.stdout.strip()
    if not hw_out:
        return True, empty_w, "OK"
    try:
        if hw_out.lstrip().startswith("{"):
            hw_obj = verifier.loads_strict(hw_out)
            if not isinstance(hw_obj, dict):
                return False, empty_w, "STATE_MONOTONIC_CMD_INVALID: witness JSON must be an object"
            hw_prom = hw_obj.get("promotion_sequence", 0)
            if type(hw_prom) is not int or hw_prom < 0:
                return False, empty_w, "STATE_MONOTONIC_CMD_INVALID: promotion_sequence must be non-negative int"
            if hw_prom == 0:
                return True, empty_w, "OK"
            for fn in ("release_sequence", "approval_sequence", "minimum_permitted_release_sequence", "last_revocation_sequence"):
                v = hw_obj.get(fn)
                min_v = 0 if fn == "last_revocation_sequence" else 1
                if type(v) is not int or v < min_v:
                    return False, empty_w, f"STATE_MONOTONIC_CMD_INVALID: witness promotion_sequence > 0 missing valid integer {fn}"
            bg_raw = hw_obj.get("used_break_glass_ids", [])
            if not isinstance(bg_raw, list):
                return False, empty_w, "STATE_MONOTONIC_CMD_INVALID: used_break_glass_ids must be a list"
            return True, {
                "promotion_sequence": hw_prom,
                "release_sequence": hw_obj["release_sequence"],
                "approval_sequence": hw_obj["approval_sequence"],
                "minimum_permitted_release_sequence": hw_obj["minimum_permitted_release_sequence"],
                "last_revocation_sequence": hw_obj["last_revocation_sequence"],
                "used_break_glass_ids": sorted({str(x).strip() for x in bg_raw if str(x).strip()}),
            }, "OK"
        hw_prom = int(hw_out)
        if hw_prom < 0:
            return False, empty_w, "STATE_MONOTONIC_CMD_INVALID: negative promotion_sequence"
        if hw_prom > 0:
            return False, empty_w, "STATE_MONOTONIC_CMD_INVALID: witness promotion_sequence > 0 must return full JSON state"
        return True, empty_w, "OK"
    except Exception as exc:
        return False, empty_w, f"STATE_MONOTONIC_CMD_INVALID: {exc}"


def _switch_active_slot_link(active_link: Path, target_slot: Path) -> None:
    active_link.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = active_link.parent / f".{active_link.name}.tmp.{os.getpid()}.{time.time_ns()}"
    try:
        os.symlink(str(target_slot), str(tmp_link), target_is_directory=True)
        os.replace(str(tmp_link), str(active_link))
        verifier._fsync_parent_dir(active_link)
    finally:
        tmp_link.unlink(missing_ok=True)


def verify_promotion_transition(
    candidate_state: dict[str, Any],
    current_state: dict[str, Any] | None,
    *,
    enterprise_jwks: dict[str, Any] | None = None,
    candidate_envelope: dict[str, Any] | None = None,
    current_envelope: dict[str, Any] | None = None,
    break_glass_envelope: dict[str, Any] | None = None,
    state_out_path: Path | None = None,
    init_promotion: bool = False,
    now: float | None = None,
    monotonic_state_cmd: list[str] | None = None,
    require_monotonic_witness: bool = False,
    require_key_roles: bool = False,
    slots_dir: Path | None = None,
    active_link: Path | None = None,
    healthcheck_cmd: list[str] | None = None,
    state_only: bool = False,
    sealed: bool = False,
    allow_unwitnessed_local_hwm: bool = False,
) -> tuple[int, str]:
    """Verify Schema E monotonic promotion / anti-rollback state transition (returns §7 exit codes)."""
    now_ts = time.time() if now is None else float(now)
    if state_out_path is None:
        return 22, "STATE_MISSING: --state-out is required for durable promotion state persistence"
    if sealed and state_only:
        return 16, "SEALED_POLICY_VIOLATION: --state-only is prohibited under --sealed"
    if sealed and (slots_dir is None or active_link is None or not healthcheck_cmd):
        return 16, "SEALED_POLICY_VIOLATION: --sealed promotion requires --slots-dir, --active-link, and --healthcheck-cmd"
    if slots_dir is not None or active_link is not None:
        if state_only:
            return 10, "SCHEMA_OR_SERIALIZATION_INVALID: --state-only cannot be combined with --slots-dir or --active-link"
        if (slots_dir is not None) != (active_link is not None):
            return 10, "SCHEMA_OR_SERIALIZATION_INVALID: --slots-dir and --active-link must be provided together"
        if not healthcheck_cmd:
            return 16, "SEALED_POLICY_VIOLATION: A/B slot promotion requires --healthcheck-cmd"
    elif healthcheck_cmd:
        return 10, "SCHEMA_OR_SERIALIZATION_INVALID: --healthcheck-cmd requires --slots-dir and --active-link"

    if sealed and not allow_unwitnessed_local_hwm:
        require_monotonic_witness = True
    if require_monotonic_witness and not monotonic_state_cmd:
        return 22, "STATE_MONOTONIC_WITNESS_REQUIRED: --require-monotonic-witness requires --monotonic-state-cmd"
    if enterprise_jwks is None or candidate_envelope is None:
        return 11, "PROMOTION_SIGNATURE_INVALID: --candidate must be a DSSE envelope verified against --enterprise-key"

    ok, err, stmt, _, _, _, _ = verifier.verify_dsse_envelope(
        candidate_envelope,
        enterprise_jwks,
        expected_role="enterprise_approval",
        require_role=require_key_roles,
    )
    if not ok or stmt is None:
        return 11 if "SIGNATURE" in err else 12, f"PROMOTION_SIGNATURE_INVALID: {err}"
    if stmt.get("predicateType") != "https://ouroboros-sentinel.dev/schemas/promotion-state/v1":
        return 10, "SCHEMA_OR_SERIALIZATION_INVALID: candidate missing promotion-state/v1 predicateType"
    cand = stmt.get("predicate") or {}

    req_keys = ("promotion_sequence", "release_sequence", "approval_sequence", "active_slot", "active_version", "minimum_permitted_release_sequence", "last_revocation_sequence")
    for k in req_keys:
        if k not in cand:
            return 10, f"SCHEMA_OR_SERIALIZATION_INVALID: missing {k}"
    for fname in ("promotion_sequence", "release_sequence", "minimum_permitted_release_sequence", "approval_sequence", "last_revocation_sequence"):
        cv = cand.get(fname)
        if type(cv) is not int or (fname != "last_revocation_sequence" and cv < 1) or (fname == "last_revocation_sequence" and cv < 0):
            return 10, f"SCHEMA_OR_SERIALIZATION_INVALID: {fname} must be a valid integer"
    slot_name = str(cand.get("active_slot") or "").strip()
    if not slot_name or not re.fullmatch(r"[A-Za-z0-9._-]+", slot_name):
        return 10, "SCHEMA_OR_SERIALIZATION_INVALID: invalid active_slot identifier"

    with verifier._exclusive_state_lock(state_out_path):
        txn_path = Path(f"{state_out_path}.txn.json")
        rec_path = Path(f"{state_out_path}.recovery_required.json")
        if rec_path.exists() or txn_path.exists():
            j_src = rec_path if rec_path.exists() else txn_path
            try:
                j_doc = verifier.loads_strict(j_src.read_text(encoding="utf-8"))
            except Exception as exc:
                return 22, f"OS_WITNESS_RECOVERY_REQUIRED: unreadable promotion witness journal ({exc})"
            has_witness_txn = bool(j_doc.get("has_witness", bool(j_doc.get("pre_witness") or j_doc.get("candidate_witness"))))
            if has_witness_txn:
                if not monotonic_state_cmd:
                    return 22, "OS_WITNESS_RECOVERY_REQUIRED: pending promotion witness transaction requires --monotonic-state-cmd to reconcile"
                rj_ok, rj_state, rj_err = _read_promotion_witness(monotonic_state_cmd)
                if not rj_ok:
                    verifier.atomic_write_json(rec_path, j_doc)
                    return 22, f"OS_WITNESS_RECOVERY_REQUIRED: {rj_err}"
                if rj_state == j_doc.get("candidate_witness"):
                    verifier.atomic_write_json(state_out_path, j_doc["candidate_envelope"])
                    if j_doc.get("active_link") and j_doc.get("target_slot"):
                        _switch_active_slot_link(Path(j_doc["active_link"]), Path(j_doc["target_slot"]))
                elif rj_state == j_doc.get("pre_witness"):
                    prev_b64 = j_doc.get("prev_state_b64")
                    _restore_state_file(state_out_path, base64.b64decode(prev_b64) if isinstance(prev_b64, str) else None)
                    if j_doc.get("active_link") and j_doc.get("target_slot"):
                        al = Path(j_doc["active_link"])
                        ts_p = Path(j_doc["target_slot"])
                        if al.is_symlink() and os.readlink(al) == str(ts_p):
                            _restore_active_slot_link(al, installed_target=ts_p, previous_target=j_doc.get("prev_link_target"))
                else:
                    verifier.atomic_write_json(rec_path, j_doc)
                    return 22, "OS_WITNESS_RECOVERY_REQUIRED: promotion witness matches neither pre-state nor candidate"
            else:
                disk_matches_cand = False
                if state_out_path.exists():
                    try:
                        disk_matches_cand = (
                            verifier.loads_strict(state_out_path.read_text(encoding="utf-8")) == j_doc.get("candidate_envelope")
                        )
                    except Exception:
                        disk_matches_cand = False
                if disk_matches_cand:
                    if j_doc.get("active_link") and j_doc.get("target_slot"):
                        _switch_active_slot_link(Path(j_doc["active_link"]), Path(j_doc["target_slot"]))
                else:
                    prev_b64 = j_doc.get("prev_state_b64")
                    _restore_state_file(state_out_path, base64.b64decode(prev_b64) if isinstance(prev_b64, str) else None)
                    if j_doc.get("active_link") and j_doc.get("target_slot"):
                        al = Path(j_doc["active_link"])
                        ts_p = Path(j_doc["target_slot"])
                        if al.is_symlink() and os.readlink(al) == str(ts_p):
                            _restore_active_slot_link(al, installed_target=ts_p, previous_target=j_doc.get("prev_link_target"))
            txn_path.unlink(missing_ok=True)
            rec_path.unlink(missing_ok=True)
            verifier._fsync_parent_dir(state_out_path)

        return _verify_promotion_transition_locked(
            cand=cand,
            slot_name=slot_name,
            candidate_envelope=candidate_envelope,
            current_state=current_state,
            current_envelope=current_envelope,
            break_glass_envelope=break_glass_envelope,
            enterprise_jwks=enterprise_jwks,
            state_out_path=state_out_path,
            txn_path=txn_path,
            rec_path=rec_path,
            init_promotion=init_promotion,
            now_ts=now_ts,
            monotonic_state_cmd=monotonic_state_cmd,
            require_key_roles=require_key_roles,
            slots_dir=slots_dir,
            active_link=active_link,
            healthcheck_cmd=healthcheck_cmd,
            sealed=sealed,
            allow_unwitnessed_local_hwm=allow_unwitnessed_local_hwm,
        )


def _verify_promotion_transition_locked(
    *,
    cand: dict[str, Any],
    slot_name: str,
    candidate_envelope: dict[str, Any],
    current_state: dict[str, Any] | None,
    current_envelope: dict[str, Any] | None,
    break_glass_envelope: dict[str, Any] | None,
    enterprise_jwks: dict[str, Any],
    state_out_path: Path,
    txn_path: Path,
    rec_path: Path,
    init_promotion: bool,
    now_ts: float,
    monotonic_state_cmd: list[str] | None,
    require_key_roles: bool,
    slots_dir: Path | None,
    active_link: Path | None,
    healthcheck_cmd: list[str] | None,
    sealed: bool,
    allow_unwitnessed_local_hwm: bool,
) -> tuple[int, str]:
    disk_cur: dict[str, Any] | None = None
    disk_used_bg_ids: set[str] = set()
    prev_state_bytes: bytes | None = None
    if state_out_path.exists():
        if init_promotion:
            return 15, f"ANTI_ROLLBACK_VIOLATION: cannot --init-promotion when durable --state-out ({state_out_path}) already exists"
        try:
            prev_state_bytes = state_out_path.read_bytes()
            disk_env = verifier.loads_strict(prev_state_bytes.decode("utf-8"))
        except Exception as exc:
            return 22, f"STATE_CORRUPT: unreadable durable promotion state ({exc})"
        d_ok, d_err, d_stmt, _, _, _, _ = verifier.verify_dsse_envelope(
            disk_env,
            enterprise_jwks,
            expected_role="enterprise_approval",
            require_role=require_key_roles,
        )
        if not d_ok or d_stmt is None:
            return 11 if "SIGNATURE" in d_err else 12, f"PROMOTION_SIGNATURE_INVALID: durable state_out_path invalid ({d_err})"
        if d_stmt.get("predicateType") != "https://ouroboros-sentinel.dev/schemas/promotion-state/v1":
            return 10, "SCHEMA_OR_SERIALIZATION_INVALID: durable state_out_path missing promotion-state/v1 predicateType"
        disk_cur = d_stmt.get("predicate") or {}
        disk_used_bg_ids = {str(x).strip() for x in (disk_cur.get("used_break_glass_ids") or []) if str(x).strip()}
        d_bg = disk_cur.get("break_glass")
        if isinstance(d_bg, dict) and d_bg.get("used") and d_bg.get("authorization_id"):
            disk_used_bg_ids.add(str(d_bg["authorization_id"]).strip())

    cur: dict[str, Any] | None = None
    if current_envelope is not None:
        c_ok, c_err, c_stmt, _, _, _, _ = verifier.verify_dsse_envelope(
            current_envelope,
            enterprise_jwks,
            expected_role="enterprise_approval",
            require_role=require_key_roles,
        )
        if not c_ok or c_stmt is None:
            return 11 if "SIGNATURE" in c_err else 12, f"PROMOTION_SIGNATURE_INVALID: current state invalid ({c_err})"
        if c_stmt.get("predicateType") != "https://ouroboros-sentinel.dev/schemas/promotion-state/v1":
            return 10, "SCHEMA_OR_SERIALIZATION_INVALID: current state missing promotion-state/v1 predicateType"
        cur = c_stmt.get("predicate") or {}
    elif current_state is not None:
        return 11, "PROMOTION_SIGNATURE_INVALID: --current must be an enterprise-signed DSSE envelope"
    elif disk_cur is not None:
        cur = disk_cur
    elif not init_promotion:
        return 22, "STATE_MISSING: current promotion state missing; pass --init-promotion to initialize"

    if disk_cur is not None and cur is not None:
        for fname in ("promotion_sequence", "release_sequence", "minimum_permitted_release_sequence", "approval_sequence", "last_revocation_sequence"):
            if type(cur.get(fname)) is not int or type(disk_cur.get(fname)) is not int:
                return 10, f"SCHEMA_OR_SERIALIZATION_INVALID: {fname} must be a strict integer"
            if int(cur[fname]) < int(disk_cur[fname]):
                return 15, f"ANTI_ROLLBACK_VIOLATION: --current {fname}={cur[fname]} < durable --state-out {disk_cur[fname]}"
        if cur["promotion_sequence"] == disk_cur["promotion_sequence"] and cur != disk_cur:
            return 15, "ANTI_ROLLBACK_VIOLATION: --current diverges from durable --state-out at same promotion_sequence"
        cur_bg_check = {str(x).strip() for x in (cur.get("used_break_glass_ids") or []) if str(x).strip()}
        c_bg_check = cur.get("break_glass")
        if isinstance(c_bg_check, dict) and c_bg_check.get("used") and c_bg_check.get("authorization_id"):
            cur_bg_check.add(str(c_bg_check["authorization_id"]).strip())
        if not disk_used_bg_ids.issubset(cur_bg_check):
            return 25, "RECOVERY_AUTH_INVALID: --current dropped historical used_break_glass_ids recorded in --state-out"

    hw_state: dict[str, Any] = {
        "promotion_sequence": 0,
        "release_sequence": 0,
        "approval_sequence": 0,
        "minimum_permitted_release_sequence": 0,
        "last_revocation_sequence": 0,
        "used_break_glass_ids": [],
    }
    hw_used_bg_ids: set[str] = set()
    if monotonic_state_cmd:
        hw_ok, hw_state, hw_err = _read_promotion_witness(monotonic_state_cmd)
        if not hw_ok:
            return 22, hw_err
        hw_prom = int(hw_state["promotion_sequence"])
        hw_rel = int(hw_state["release_sequence"])
        hw_app = int(hw_state["approval_sequence"])
        hw_min_rel = int(hw_state["minimum_permitted_release_sequence"])
        hw_rev = int(hw_state["last_revocation_sequence"])
        hw_used_bg_ids = set(hw_state["used_break_glass_ids"])
        if init_promotion and hw_prom > 0:
            return 15, f"ANTI_ROLLBACK_VIOLATION: monotonic witness already at promotion_sequence={hw_prom} on --init-promotion"
        if hw_prom > 0:
            if cur is not None:
                if int(cur["promotion_sequence"]) < hw_prom:
                    return 15, f"HWM_STATE_RESTORE_DETECTED: local promotion_sequence={cur['promotion_sequence']} behind monotonic witness {hw_prom}"
                if int(cur["promotion_sequence"]) == hw_prom and (
                    int(cur["release_sequence"]) != hw_rel
                    or int(cur["approval_sequence"]) != hw_app
                    or int(cur["minimum_permitted_release_sequence"]) != hw_min_rel
                    or int(cur["last_revocation_sequence"]) != hw_rev
                ):
                    return 15, f"WITNESS_EQUIVOCATION: local state at promotion_sequence={hw_prom} diverges from monotonic witness"
            if cand["promotion_sequence"] <= hw_prom or cand["approval_sequence"] <= hw_app or cand["last_revocation_sequence"] < hw_rev:
                return 15, f"ANTI_ROLLBACK_VIOLATION: candidate (prom={cand['promotion_sequence']}, app={cand['approval_sequence']}, rev={cand['last_revocation_sequence']}) behind monotonic witness (prom={hw_prom}, app={hw_app}, rev={hw_rev})"
    else:
        hw_prom = hw_rel = hw_app = hw_min_rel = hw_rev = 0

    bg = cand.get("break_glass") or {}
    is_break_glass = bool(isinstance(bg, dict) and bg.get("used"))
    if cur is None and hw_prom == 0 and is_break_glass:
        return 25, "RECOVERY_AUTH_INVALID: break-glass downgrade not permitted on --init-promotion"

    new_used_bg_ids = set(disk_used_bg_ids) | set(hw_used_bg_ids)
    if cur is not None or hw_prom > 0:
        for fname in ("promotion_sequence", "release_sequence", "minimum_permitted_release_sequence", "approval_sequence", "last_revocation_sequence"):
            if type(cand.get(fname)) is not int:
                return 10, f"SCHEMA_OR_SERIALIZATION_INVALID: {fname} must be a strict integer"
            if cur is not None and type(cur.get(fname)) is not int:
                return 10, f"SCHEMA_OR_SERIALIZATION_INVALID: {fname} must be a strict integer"

        c_prom = cand["promotion_sequence"]
        o_prom = max(int(cur["promotion_sequence"]) if cur is not None else 0, hw_prom)
        c_rel = cand["release_sequence"]
        o_rel = max(int(cur["release_sequence"]) if cur is not None else 0, hw_rel)
        c_min_rel = cand["minimum_permitted_release_sequence"]
        o_min_rel = max(int(cur["minimum_permitted_release_sequence"]) if cur is not None else 0, hw_min_rel)
        c_app = cand["approval_sequence"]
        o_app = max(int(cur["approval_sequence"]) if cur is not None else 0, hw_app)
        c_rev = cand["last_revocation_sequence"]
        o_rev = max(int(cur["last_revocation_sequence"]) if cur is not None else 0, hw_rev)
        used_bg_ids = (
            ({str(x).strip() for x in (cur.get("used_break_glass_ids") or []) if str(x).strip()} if cur is not None else set())
            | set(disk_used_bg_ids)
            | set(hw_used_bg_ids)
        )
        if cur is not None:
            cur_bg = cur.get("break_glass")
            if isinstance(cur_bg, dict) and cur_bg.get("used") and cur_bg.get("authorization_id"):
                used_bg_ids.add(str(cur_bg["authorization_id"]).strip())

        if c_prom <= o_prom:
            return 15, f"ANTI_ROLLBACK_VIOLATION: promotion_sequence {c_prom} <= {o_prom}"
        if c_app <= o_app:
            return 15, f"ANTI_ROLLBACK_VIOLATION: approval_sequence {c_app} <= {o_app}"
        if c_rev < o_rev:
            return 15, f"ANTI_ROLLBACK_VIOLATION: last_revocation_sequence {c_rev} < {o_rev}"
        if not is_break_glass and c_min_rel < o_min_rel:
            return 15, f"ANTI_ROLLBACK_VIOLATION: minimum_permitted_release_sequence {c_min_rel} < {o_min_rel}"
        if is_break_glass and c_min_rel < min(o_min_rel, c_rel):
            return 25, f"RECOVERY_AUTH_INVALID: minimum_permitted_release_sequence {c_min_rel} < {min(o_min_rel, c_rel)}"

        expected_used = set(used_bg_ids)
        if c_rel < o_min_rel or c_rel < o_rel:
            if not is_break_glass:
                return 15, f"ANTI_ROLLBACK_VIOLATION: release_sequence {c_rel} < HWM {max(o_rel, o_min_rel)}"
            if not break_glass_envelope:
                return 25, "RECOVERY_AUTH_INVALID: break-glass downgrade requires signed recovery authorization"
            bg_ok, bg_err, bg_stmt = _verify_multi_sig_dsse(
                break_glass_envelope,
                enterprise_jwks,
                min_distinct_kids=2,
                require_key_roles=require_key_roles,
            )
            if not bg_ok or bg_stmt is None:
                return 25, f"RECOVERY_AUTH_INVALID: {bg_err}"
            if bg_stmt.get("predicateType") != "https://ouroboros-sentinel.dev/schemas/break-glass/v1":
                return 25, "RECOVERY_AUTH_INVALID: unexpected break-glass predicateType"
            bg_pred = bg_stmt.get("predicate") or {}
            auth_id = str(bg_pred.get("authorization_id") or "").strip()
            if not auth_id or auth_id in used_bg_ids:
                return 25, f"RECOVERY_AUTH_INVALID: missing or replayed authorization_id {auth_id!r}"
            cand_bg_auth = str(bg.get("authorization_id") or "").strip() if isinstance(bg, dict) else ""
            if cand_bg_auth != auth_id:
                return 25, f"RECOVERY_AUTH_INVALID: candidate break_glass.authorization_id mismatch ({cand_bg_auth!r} != {auth_id!r})"
            bg_na = bg_pred.get("not_after")
            if isinstance(bg_na, bool) or not isinstance(bg_na, (int, float)) or now_ts > float(bg_na):
                return 25, "RECOVERY_AUTH_INVALID: break-glass authorization expired or missing not_after"
            custodians = bg_pred.get("custodians") or []
            t_prom = bg_pred.get("target_promotion_sequence")
            t_rel = bg_pred.get("target_release_sequence")
            if (
                len({str(c) for c in custodians if str(c).strip()}) < 2
                or type(t_rel) is not int
                or t_rel != c_rel
                or type(t_prom) is not int
                or t_prom != c_prom
            ):
                return 25, "RECOVERY_AUTH_INVALID: break-glass requires 2 custodians and exact target sequences"
            expected_used.add(auth_id)

        if used_bg_ids or "used_break_glass_ids" in cand:
            cand_used_raw = cand.get("used_break_glass_ids")
            if not isinstance(cand_used_raw, list):
                return 25, "RECOVERY_AUTH_INVALID: candidate must preserve used_break_glass_ids list"
            cand_used = {str(x).strip() for x in cand_used_raw if str(x).strip()}
            if not used_bg_ids.issubset(cand_used):
                return 25, "RECOVERY_AUTH_INVALID: candidate dropped historical used_break_glass_ids"
            if is_break_glass and "used_break_glass_ids" in cand and not expected_used.issubset(cand_used):
                return 25, "RECOVERY_AUTH_INVALID: candidate omitted newly consumed break-glass authorization_id"
        new_used_bg_ids = expected_used

    if (slots_dir is not None) != (active_link is not None):
        return 10, "SCHEMA_OR_SERIALIZATION_INVALID: --slots-dir and --active-link must be provided together"
    target_slot: Path | None = None
    if slots_dir is not None and active_link is not None:
        slots_root = slots_dir.resolve()
        target_slot = (slots_root / slot_name).resolve()
        if slots_root not in target_slot.parents or not target_slot.is_dir():
            return 14, f"ARTIFACT_MISMATCH: target slot directory {slot_name!r} missing under {slots_root}"
        if healthcheck_cmd:
            try:
                hc = subprocess.run([*healthcheck_cmd, str(target_slot)], capture_output=True, text=True, timeout=30, check=False)
            except Exception as exc:
                return 16, f"SLOT_HEALTHCHECK_FAILED: {exc}"
            if hc.returncode != 0:
                return 16, f"SLOT_HEALTHCHECK_FAILED: leaving prior active slot untouched (rc={hc.returncode})"

    # Pre-commit validation: verify active_link is symlink or absent and persist WAL BEFORE mutating anything
    prev_link_target: str | None = None
    switched_link = False
    cand_witness_payload = {
        "promotion_sequence": cand["promotion_sequence"],
        "release_sequence": cand["release_sequence"],
        "approval_sequence": cand["approval_sequence"],
        "minimum_permitted_release_sequence": cand["minimum_permitted_release_sequence"],
        "last_revocation_sequence": cand["last_revocation_sequence"],
        "used_break_glass_ids": sorted(new_used_bg_ids),
    }

    if target_slot is not None and active_link is not None:
        try:
            if active_link.is_symlink():
                prev_link_target = os.readlink(active_link)
            elif os.path.lexists(active_link):
                return 22, f"SLOT_SWITCH_FAILED: active-link path exists but is not a symlink ({active_link})"
        except Exception as exc:
            return 22, f"SLOT_SWITCH_FAILED: {exc}"

    txn_doc = {
        "schema": "ouroboros.promotion_txn.v2",
        "has_witness": bool(monotonic_state_cmd),
        "pre_witness": hw_state,
        "candidate_witness": cand_witness_payload,
        "prev_state_b64": base64.b64encode(prev_state_bytes).decode("ascii") if prev_state_bytes is not None else None,
        "candidate_envelope": candidate_envelope,
        "active_link": str(active_link) if active_link is not None else None,
        "target_slot": str(target_slot) if target_slot is not None else None,
        "prev_link_target": prev_link_target,
    }
    try:
        verifier.atomic_write_json(txn_path, txn_doc)
    except Exception as exc:
        return 22, f"STATE_PERSISTENCE_FAILED: unable to write promotion WAL ({exc})"

    if target_slot is not None and active_link is not None:
        try:
            _switch_active_slot_link(active_link, target_slot)
            switched_link = True
        except Exception as exc:
            txn_path.unlink(missing_ok=True)
            verifier._fsync_parent_dir(state_out_path)
            return 22, f"SLOT_SWITCH_FAILED: {exc}"

    try:
        verifier.atomic_write_json(state_out_path, candidate_envelope)
    except Exception as exc:
        txn_path.unlink(missing_ok=True)
        verifier._fsync_parent_dir(state_out_path)
        rollback_error: str | None = None
        if switched_link and active_link is not None and target_slot is not None:
            try:
                _restore_active_slot_link(
                    active_link,
                    installed_target=target_slot,
                    previous_target=prev_link_target,
                )
            except Exception as rollback_exc:
                rollback_error = str(rollback_exc)
        if rollback_error is not None:
            return 22, (
                f"STATE_PERSISTENCE_FAILED: {exc}; "
                f"ACTIVE_LINK_ROLLBACK_FAILED: {rollback_error}"
            )
        if switched_link:
            return 22, f"STATE_PERSISTENCE_FAILED: {exc}; active slot restored"
        return 22, f"STATE_PERSISTENCE_FAILED: {exc}"

    if monotonic_state_cmd:
        witness_err: str | None = None
        try:
            hw_w = subprocess.run(
                [*monotonic_state_cmd, "write"],
                input=json.dumps(cand_witness_payload, sort_keys=True, separators=(",", ":")),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if hw_w.returncode != 0:
                witness_err = f"STATE_MONOTONIC_CMD_FAILED: write exited {hw_w.returncode}: {hw_w.stderr.strip()}"
        except Exception as exc:
            witness_err = f"STATE_MONOTONIC_CMD_FAILED: {exc}"

        r_ok, r_state, r_err = _read_promotion_witness(monotonic_state_cmd)
        if r_ok and r_state == cand_witness_payload:
            txn_path.unlink(missing_ok=True)
            verifier._fsync_parent_dir(state_out_path)
        elif (witness_err is not None) and r_ok and r_state == hw_state:
            rb_errs: list[str] = []
            try:
                _restore_state_file(state_out_path, prev_state_bytes)
            except Exception as state_rb_exc:
                rb_errs.append(f"STATE_ROLLBACK_FAILED: {state_rb_exc}")
            if switched_link and active_link is not None and target_slot is not None:
                try:
                    _restore_active_slot_link(
                        active_link,
                        installed_target=target_slot,
                        previous_target=prev_link_target,
                    )
                except Exception as link_rb_exc:
                    rb_errs.append(f"ACTIVE_LINK_ROLLBACK_FAILED: {link_rb_exc}")
            txn_path.unlink(missing_ok=True)
            verifier._fsync_parent_dir(state_out_path)
            if rb_errs:
                return 22, f"{witness_err}; {'; '.join(rb_errs)}"
            return 22, f"{witness_err}; active slot and state_out restored"
        else:
            try:
                verifier.atomic_write_json(rec_path, txn_doc)
                txn_path.unlink(missing_ok=True)
                verifier._fsync_parent_dir(state_out_path)
            except Exception as rec_exc:
                return 22, f"OS_WITNESS_RECOVERY_REQUIRED: witness state ambiguous and journal write failed ({rec_exc})"
            return 22, (
                f"OS_WITNESS_RECOVERY_REQUIRED: promotion witness write/read ambiguous "
                f"(write_err={witness_err}, read_ok={r_ok}, read_err={r_err})"
            )
    else:
        txn_path.unlink(missing_ok=True)
        verifier._fsync_parent_dir(state_out_path)

    if switched_link:
        if sealed and allow_unwitnessed_local_hwm and not monotonic_state_cmd:
            return 0, f"PROMOTION_VERIFIED_UNWITNESSED_LAB: slot={cand['active_slot']} version={cand['active_version']} seq={cand['promotion_sequence']}"
        return 0, f"PROMOTION_SLOT_VERIFIED: slot={cand['active_slot']} version={cand['active_version']} seq={cand['promotion_sequence']}"
    return 0, f"PROMOTION_STATE_ONLY_VERIFIED [NO_SLOT_SWITCH]: target_slot={cand['active_slot']} version={cand['active_version']} seq={cand['promotion_sequence']}"


def create_runtime_evidence_attestation(
    enterprise_priv_jwk: dict[str, Any],
    *,
    oci_digest: str,
    peer_uid: int,
    container_id: str,
    socket_path: str = "/run/mcp/backend.sock",
    now: float | None = None,
    signer_cmd: list[str] | None = None,
) -> dict[str, Any]:
    """Create an Enterprise-signed DSSE Runtime Evidence attestation for a UDS OCI backend."""
    dig = str(oci_digest or "").strip().lower()
    if not dig.startswith("sha256:"):
        dig = f"sha256:{dig.removeprefix('0x')}"
    hex64 = dig.removeprefix("sha256:")
    if not _SHA256_HEX_RE.fullmatch(hex64) or len(set(hex64)) <= 1:
        raise ValueError("oci_digest must be a valid non-placeholder sha256:<64hex> digest")
    if type(peer_uid) is not int or peer_uid < 0:
        raise ValueError("peer_uid must be a non-negative integer")
    cid = str(container_id or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{12,64}", cid) or len(set(cid)) <= 1:
        raise ValueError("container_id must be a 12-64 char non-placeholder hex identifier")

    now_ts = int(time.time() if now is None else now)
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": f"container:{cid}", "digest": {"sha256": hex64}}],
        "predicateType": "https://ouroboros-sentinel.dev/schemas/runtime-evidence/v1",
        "predicate": {
            "oci_digest": f"sha256:{hex64}",
            "peer_uid": peer_uid,
            "container_id": cid,
            "socket_path": str(socket_path or "/run/mcp/backend.sock"),
            "issued_at": now_ts,
            "expires_at": now_ts + 86400,
        },
    }
    payload_bytes = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_type = "application/vnd.in-toto+json"
    pae = verifier.dsse_pae(payload_type, payload_bytes)
    sig = _sign_es256_p256(pae, priv_jwk=enterprise_priv_jwk, signer_cmd=signer_cmd)
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [{"keyid": str(enterprise_priv_jwk["kid"]), "sig": base64.b64encode(sig).decode("ascii")}],
    }
