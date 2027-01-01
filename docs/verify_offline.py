#!/usr/bin/env python3
"""Air-gapped, zero-dependency DSSE / in-toto v1 ES256 verifier for Ouroboros Sentinel.

Verifies an Ouroboros Sentinel Trust Passport 100% offline:
  1. DSSE Pre-Authentication Encoding (PAE) & ES256 signature against local JWKS
     (uses `cryptography` OpenSSL ECDSA P-256 when installed, with pure-stdlib
     NIST P-256 fallback).
  2. ES256 signature, SHA-256 integrity, and max-age freshness of local
     `revocations.json` (required by default; `--max-revocation-age-hours`, default 168h).
  3. Mandatory certificate freshness window (`expires_at` required, `now <= expires_at`).
  4. Audit verdict (`audit_passed is True`) and revocation status.
  5. Optional subject SHA-256, 40-char `gitCommit`, and multi-subject release
     artifact (`--expected-artifact-sha256` / `--expected-artifact-sha512`) bindings.

Exit codes:
  0  VALID
  2  SIGNATURE_INVALID (tampered DSSE/revocations, unknown keyid, or malformed envelope)
  3  EXPIRED (missing or past `expires_at`)
  4  REVOKED (revoked nonce, missing required `revocations.json`, or stale `revocations.json`)
  5  SUBJECT_MISMATCH (`--expected-sha256`, `--expected-commit`, or artifact digest mismatch)
  6  AUDIT_FAILED (`audit_passed` is false)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import re
import sys
import time
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives import hashes as _crypto_hashes
    from cryptography.hazmat.primitives.asymmetric import ec as _crypto_ec
    from cryptography.hazmat.primitives.asymmetric import utils as _crypto_utils
    _HAS_CRYPTOGRAPHY = True
except Exception:
    _HAS_CRYPTOGRAPHY = False

# NIST P-256 (secp256r1) curve parameters
_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_A = _P - 3
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = ((3 * x1 * x1 + _A) * pow(2 * y1, -1, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k: int, pt: tuple[int, int]) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _decode_jwk_coord(val: Any) -> int | None:
    if not isinstance(val, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", val):
        return None
    try:
        raw = base64.urlsafe_b64decode(val + "=")
    except Exception:
        return None
    return int.from_bytes(raw, "big") if len(raw) == 32 else None


def _valid_p256_jwk(jwk: Any) -> bool:
    if not (isinstance(jwk, dict) and jwk.get("kty") == "EC" and jwk.get("crv") == "P-256"):
        return False
    if jwk.get("use") not in (None, "", "sig") or jwk.get("alg") not in (None, "", "ES256"):
        return False
    qx = _decode_jwk_coord(jwk.get("x"))
    qy = _decode_jwk_coord(jwk.get("y"))
    if qx is None or qy is None or not (0 <= qx < _P and 0 <= qy < _P):
        return False
    return (qy * qy - (qx * qx * qx + _A * qx + _B)) % _P == 0


def _verify_es256_stdlib(message: bytes, raw_sig_64: bytes, jwk: dict[str, Any]) -> bool:
    if len(raw_sig_64) != 64 or not _valid_p256_jwk(jwk):
        return False
    r = int.from_bytes(raw_sig_64[:32], "big")
    s = int.from_bytes(raw_sig_64[32:], "big")
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    qx = _decode_jwk_coord(jwk["x"])
    qy = _decode_jwk_coord(jwk["y"])
    if qx is None or qy is None:
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, -1, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    pt = _point_add(_point_mul(u1, (_GX, _GY)), _point_mul(u2, (qx, qy)))
    if pt is None:
        return False
    return (pt[0] % _N) == r


def _verify_es256_cryptography(message: bytes, raw_sig_64: bytes, jwk: dict[str, Any]) -> bool:
    if len(raw_sig_64) != 64 or not _valid_p256_jwk(jwk):
        return False
    r = int.from_bytes(raw_sig_64[:32], "big")
    s = int.from_bytes(raw_sig_64[32:], "big")
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    qx = _decode_jwk_coord(jwk["x"])
    qy = _decode_jwk_coord(jwk["y"])
    if qx is None or qy is None:
        return False
    pub = _crypto_ec.EllipticCurvePublicNumbers(qx, qy, _crypto_ec.SECP256R1()).public_key()
    der = _crypto_utils.encode_dss_signature(r, s)
    try:
        pub.verify(der, message, _crypto_ec.ECDSA(_crypto_hashes.SHA256()))
        return True
    except Exception:
        return False


def verify_es256(
    message: bytes,
    raw_sig_64: bytes,
    jwk: dict[str, Any],
    *,
    force_stdlib: bool = False,
) -> bool:
    if _HAS_CRYPTOGRAPHY and not force_stdlib:
        try:
            return _verify_es256_cryptography(message, raw_sig_64, jwk)
        except Exception:
            return False
    return _verify_es256_stdlib(message, raw_sig_64, jwk)


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    pt = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt)).encode("ascii")
        + b" "
        + pt
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def verify_revocations_manifest(
    revocations: dict[str, Any],
    jwks: dict[str, Any],
    *,
    force_stdlib: bool = False,
) -> tuple[bool, str]:
    """Verify the ES256 signature and SHA-256 digest of revocations.json."""
    if not isinstance(revocations, dict) or revocations.get("schema") not in ("ouroboros.revocations.v1", "ouroboros.revocations.v2"):
        return False, "SIGNATURE_INVALID: invalid revocations.json schema"
    entries = revocations.get("entries")
    if not isinstance(entries, list):
        return False, "SIGNATURE_INVALID: revocations.json entries must be a list"
    if revocations.get("revocation_count") != len(entries):
        return False, "SIGNATURE_INVALID: revocations.json revocation_count mismatch"

    canon_entries = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    expected_sha = "0x" + hashlib.sha256(canon_entries.encode("utf-8")).hexdigest()
    if revocations.get("revocations_sha256") != expected_sha:
        return False, "SIGNATURE_INVALID: revocations.json SHA-256 integrity mismatch"

    gen_at = revocations.get("generated_at")
    if isinstance(gen_at, bool) or not isinstance(gen_at, int):
        return False, "SIGNATURE_INVALID: revocations.json missing integer generated_at"

    kid = revocations.get("signing_kid")
    sig_b64u = revocations.get("signature_b64u")
    keys_by_kid = {k.get("kid"): k for k in jwks.get("keys", []) if isinstance(k, dict)}
    jwk = keys_by_kid.get(kid)
    if not jwk or not isinstance(sig_b64u, str) or not sig_b64u:
        return False, "SIGNATURE_INVALID: revocations.json unknown signing_kid or missing signature"

    try:
        raw_sig = _b64u_decode(sig_b64u)
    except Exception:
        return False, "SIGNATURE_INVALID: malformed revocations.json signature encoding"

    signed_msg = f"revocations:{gen_at}:{expected_sha}".encode("utf-8")
    if not verify_es256(signed_msg, raw_sig, jwk, force_stdlib=force_stdlib):
        return False, "SIGNATURE_INVALID: revocations.json ES256 signature verification failed"

    _v1_sunset_utc = 1798761600  # 2027-01-01T00:00:00Z
    v2_fields_present = any(
        revocations.get(k) is not None
        for k in ("sequence", "snapshot_digest", "snapshot_signature_b64u", "revoked_kids", "valid_until")
    )
    has_seq = "sequence" in revocations and revocations.get("sequence") is not None
    must_verify_v2 = (
        revocations.get("schema") == "ouroboros.revocations.v2"
        or gen_at >= _v1_sunset_utc
        or v2_fields_present
    )
    if must_verify_v2:
        if not has_seq or isinstance(revocations.get("sequence"), bool) or not isinstance(revocations.get("sequence"), int) or int(revocations["sequence"]) < 1:
            return False, "REVOCATION_ROLLBACK: revocations.json missing valid monotonic sequence"
        if isinstance(revocations.get("valid_until"), bool) or not isinstance(revocations.get("valid_until"), int):
            return False, "REVOCATION_ROLLBACK: revocations.json missing integer valid_until"
        if not isinstance(revocations.get("revoked_kids"), list):
            return False, "REVOCATION_ROLLBACK: revocations.json missing revoked_kids list"
        min_ver = str(revocations.get("minimum_client_version") or "0.0.0")
        if not re.fullmatch(r"\d+\.\d+\.\d+", min_ver):
            return False, "SIGNATURE_INVALID: invalid minimum_client_version"
        core = {
            "schema": revocations.get("schema"),
            "sequence": revocations.get("sequence"),
            "previous_snapshot_digest": revocations.get("previous_snapshot_digest"),
            "generated_at": revocations.get("generated_at"),
            "valid_until": revocations.get("valid_until"),
            "minimum_client_version": revocations.get("minimum_client_version"),
            "revoked_kids": revocations.get("revoked_kids") or [],
            "revocation_count": revocations.get("revocation_count"),
            "revocations_sha256": revocations.get("revocations_sha256"),
        }
        exp_snap_sha = "0x" + hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if revocations.get("snapshot_digest") != exp_snap_sha:
            return False, "SIGNATURE_INVALID: revocations.json snapshot_digest mismatch"
        snap_sig_b64u = revocations.get("snapshot_signature_b64u")
        if not isinstance(snap_sig_b64u, str) or not snap_sig_b64u:
            return False, "SIGNATURE_INVALID: revocations.json missing snapshot_signature_b64u"
        try:
            snap_raw_sig = _b64u_decode(snap_sig_b64u)
        except Exception:
            return False, "SIGNATURE_INVALID: malformed snapshot_signature_b64u"
        prev_d_raw = revocations.get("previous_snapshot_digest")
        if prev_d_raw is not None and (not isinstance(prev_d_raw, str) or not re.fullmatch(r"0x[0-9a-f]{64}", prev_d_raw)):
            return False, "SIGNATURE_INVALID: invalid previous_snapshot_digest"
        prev_d = prev_d_raw if prev_d_raw is not None else "genesis"
        v2_msg = f"revocations.v2:{revocations['sequence']}:{prev_d}:{gen_at}:{min_ver}:{exp_snap_sha}".encode("utf-8")
        if not verify_es256(v2_msg, snap_raw_sig, jwk, force_stdlib=force_stdlib):
            return False, "SIGNATURE_INVALID: revocations.json v2 monotonic signature failed"
    return True, "OK"


def _reject_dup_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _reject_non_finite(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {val!r}")


def _loads_strict(raw: str):
    return json.loads(raw, object_pairs_hook=_reject_dup_keys, parse_constant=_reject_non_finite)


def verify_bundle(
    bundle: dict[str, Any],
    jwks: dict[str, Any],
    revocations: dict[str, Any] | None = None,
    *,
    now: float | None = None,
    expected_sha256: str | None = None,
    expected_commit: str | None = None,
    expected_artifact_sha256: str | None = None,
    expected_artifact_sha512: str | None = None,
    max_revocation_age_hours: float | None = 168.0,
    allow_missing_revocations: bool = False,
    allow_failed_audit: bool = False,
    force_stdlib: bool = False,
) -> tuple[int, str, dict[str, Any] | None]:
    now_ts = time.time() if now is None else float(now)
    keys_by_kid = {k.get("kid"): k for k in jwks.get("keys", []) if isinstance(k, dict)}

    payload_type = bundle.get("payloadType")
    payload_b64 = bundle.get("payload")
    sigs = bundle.get("signatures") or []
    if not payload_type or not payload_b64 or not sigs:
        return (2, "SIGNATURE_INVALID: malformed DSSE envelope", None)

    try:
        payload_bytes = base64.b64decode(payload_b64)
        statement = _loads_strict(payload_bytes.decode("utf-8"))
    except Exception as exc:
        return (2, f"SIGNATURE_INVALID: invalid payload encoding ({exc})", None)

    pae = dsse_pae(payload_type, payload_bytes)
    sig_ok = False
    v_kid: str | None = None
    for entry in sigs:
        kid = entry.get("keyid")
        jwk = keys_by_kid.get(kid)
        if not jwk:
            continue
        try:
            raw_sig = base64.b64decode(entry["sig"])
        except Exception:
            continue
        if verify_es256(pae, raw_sig, jwk, force_stdlib=force_stdlib):
            sig_ok = True
            v_kid = str(kid) if kid else None
            break

    if not sig_ok:
        return (2, "SIGNATURE_INVALID: DSSE ES256 signature verification failed", None)

    if revocations is None:
        if not allow_missing_revocations:
            return (4, "REVOCATION_LIST_REQUIRED: pass revocations.json (or --allow-missing-revocations)", statement)
    else:
        rev_ok, rev_err = verify_revocations_manifest(revocations, jwks, force_stdlib=force_stdlib)
        if not rev_ok:
            return (2, rev_err, None)
        if v_kid:
            for rk in revocations.get("revoked_kids") or []:
                if isinstance(rk, dict) and rk.get("kid") == v_kid:
                    return (4, f"REVOKED: signing key '{v_kid}' is revoked", statement)
        if max_revocation_age_hours is not None and max_revocation_age_hours > 0:
            age_sec = now_ts - float(revocations["generated_at"])
            if age_sec > float(max_revocation_age_hours) * 3600.0:
                return (
                    4,
                    f"REVOCATION_LIST_STALE: revocations.json is {age_sec / 3600.0:.1f}h old "
                    f"(max {max_revocation_age_hours}h)",
                    statement,
                )

    predicate = statement.get("predicate") or {}
    expires_at = predicate.get("expires_at")
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)) or not math.isfinite(float(expires_at)):
        return (3, "EXPIRED: attestation missing required finite expires_at timestamp", statement)
    if now_ts > float(expires_at):
        return (3, f"EXPIRED: attestation expired at {expires_at} (now={int(now_ts)})", statement)

    nonce = predicate.get("nonce")
    if predicate.get("revoked") is True:
        return (4, f"REVOKED: attestation nonce #{nonce} is marked revoked", statement)

    if revocations is not None:
        for rev in revocations.get("entries") or []:
            if nonce is not None and rev.get("nonce") == nonce:
                reason = rev.get("reason_code", "REVOKED")
                return (4, f"REVOKED: nonce #{nonce} listed in revocations.json ({reason})", statement)

    if not allow_failed_audit and predicate.get("audit_passed") is not True:
        return (6, f"AUDIT_FAILED: attestation nonce #{nonce} has audit_passed={predicate.get('audit_passed')}", statement)

    subjects = statement.get("subject") or []
    subj_digest = (subjects[0].get("digest") or {}) if subjects else {}

    if expected_sha256:
        want_sha = expected_sha256.strip().lower().removeprefix("0x")
        actual_sha = str(subj_digest.get("sha256") or "").strip().lower().removeprefix("0x")
        if actual_sha != want_sha:
            return (5, f"SUBJECT_MISMATCH: expected sha256 {want_sha}, got {actual_sha}", statement)

    if expected_commit:
        want_c = expected_commit.strip().lower()
        actual_c = str(subj_digest.get("gitCommit") or predicate.get("git_commit") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}", actual_c) or actual_c != want_c:
            return (5, f"SUBJECT_MISMATCH: expected commit {want_c}, got {actual_c or 'none'}", statement)

    if expected_artifact_sha256:
        want_a256 = expected_artifact_sha256.strip().lower().removeprefix("0x")
        bound_256 = {
            str((s.get("digest") or {}).get("sha256") or "").strip().lower().removeprefix("0x")
            for s in subjects
            if isinstance(s, dict)
        }
        if want_a256 not in bound_256:
            return (5, f"SUBJECT_MISMATCH: artifact sha256 {want_a256} not bound in DSSE subjects", statement)

    if expected_artifact_sha512:
        want_a512 = expected_artifact_sha512.strip().lower().removeprefix("0x")
        bound_512 = {
            str((s.get("digest") or {}).get("sha512") or "").strip().lower().removeprefix("0x")
            for s in subjects
            if isinstance(s, dict)
        }
        if want_a512 not in bound_512:
            return (5, f"SUBJECT_MISMATCH: artifact sha512 {want_a512} not bound in DSSE subjects", statement)

    backend = "cryptography-openssl" if (_HAS_CRYPTOGRAPHY and not force_stdlib) else "python-stdlib-p256"
    return (0, f"VALID ({backend}): {predicate.get('repository')} nonce #{nonce} verified offline", statement)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Ouroboros Sentinel DSSE/in-toto v1 attestation offline.")
    parser.add_argument("--bundle", required=True, help="Path to local DSSE JSON envelope")
    parser.add_argument("--jwks", required=True, help="Path to local JWKS JSON file")
    parser.add_argument("--revocations", help="Path to local ES256-signed revocations.json (required by default)")
    parser.add_argument(
        "--max-revocation-age-hours",
        type=float,
        default=168.0,
        help="Maximum allowed age of revocations.json in hours (default: 168; 0 disables)",
    )
    parser.add_argument(
        "--allow-missing-revocations",
        action="store_true",
        help="Allow offline verification without revocations.json (unsafe if stale list)",
    )
    parser.add_argument("--expected-sha256", help="Optional expected subject[0] bundle SHA-256 digest")
    parser.add_argument("--expected-commit", help="Optional expected 40-char Git commit SHA")
    parser.add_argument("--expected-artifact-sha256", help="Optional expected bound package/container SHA-256")
    parser.add_argument("--expected-artifact-sha512", help="Optional expected bound npm/tarball SHA-512")
    parser.add_argument("--allow-failed-audit", action="store_true", help="Do not fail on audit_passed=false")
    parser.add_argument("--stdlib-only", action="store_true", help="Force pure-stdlib P-256 verification")
    args = parser.parse_args(argv)

    if not args.revocations and not args.allow_missing_revocations:
        print("REVOCATION_LIST_REQUIRED: pass --revocations <path> (or --allow-missing-revocations)")
        return 4

    bundle = _loads_strict(Path(args.bundle).read_text(encoding="utf-8"))
    jwks = _loads_strict(Path(args.jwks).read_text(encoding="utf-8"))
    revocations = _loads_strict(Path(args.revocations).read_text(encoding="utf-8")) if args.revocations else None

    code, msg, _ = verify_bundle(
        bundle,
        jwks,
        revocations,
        expected_sha256=args.expected_sha256,
        expected_commit=args.expected_commit,
        expected_artifact_sha256=args.expected_artifact_sha256,
        expected_artifact_sha512=args.expected_artifact_sha512,
        max_revocation_age_hours=args.max_revocation_age_hours,
        allow_missing_revocations=args.allow_missing_revocations,
        allow_failed_audit=args.allow_failed_audit,
        force_stdlib=args.stdlib_only,
    )
    print(msg)
    return code


if __name__ == "__main__":
    sys.exit(main())
