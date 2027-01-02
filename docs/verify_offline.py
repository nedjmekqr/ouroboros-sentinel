#!/usr/bin/env python3
"""Air-gapped, zero-dependency DSSE / in-toto v1 ES256 verifier for Ouroboros Sentinel.

Verifies an Ouroboros Sentinel Trust Passport 100% offline:
  1. Strict JSON parsing (rejects duplicate object keys) and DSSE PAE + ES256 signature
     against local JWKS (`cryptography` OpenSSL ECDSA P-256 when installed, with
     pure-stdlib NIST P-256 fallback).
  2. ES256 signature, SHA-256 integrity, optional monotonic `sequence` high-water mark
     (`--revocation-state`), anti-clock-rollback, and freshness (`legacy` 168h or
     4-state `sealed-72h`: NORMAL / WARNING / DEGRADED / EXPIRED).
  3. Optional Dual-Trust Enterprise Co-Signature (`--enterprise-key` +
     `--enterprise-approval`) enforcing strict key separation (`INV-01`/`INV-02`).
  4. Mandatory certificate freshness window (`expires_at` required, `now <= expires_at`).
  5. Audit verdict (`audit_passed is True`) and revocation status.
  6. Optional subject SHA-256, 40-char `gitCommit`, and bound artifact digest checks.

Exit codes (`--exit-profile legacy`, default):
  0  VALID
  2  SIGNATURE_INVALID
  3  EXPIRED
  4  REVOKED / STALE / ROLLBACK
  5  SUBJECT_MISMATCH
  6  AUDIT_FAILED
  7  ENTERPRISE_APPROVAL_INVALID

Exit codes (`--exit-profile sealed`):
  0  VALID
  10 SCHEMA_OR_SERIALIZATION_INVALID
  11 SIGNATURE_INVALID
  12 UNKNOWN_OR_OVERLAPPING_KEY
  13 REVOKED_OR_EXPIRED_OR_STALE
  14 ARTIFACT_OR_DIGEST_MISMATCH
  15 ANTI_ROLLBACK_VIOLATION
  16 POLICY_OR_AUDIT_FAILED
  19 CLOCK_ROLLBACK_DETECTED
  22 STATE_OR_CRYPTO_BACKEND_FAILURE
  23 ENTERPRISE_APPROVAL_INVALID
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterator

CLIENT_VERSION = "3.12.7"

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

_LEGACY_TO_SEALED_CODE = {
    0: 0,
    2: 11,
    3: 13,
    4: 13,
    5: 14,
    6: 16,
    7: 23,
}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _reject_non_finite(val: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {val!r}")


def loads_strict(raw_text: str) -> Any:
    """Parse JSON while rejecting duplicate object keys and non-finite constants."""
    return json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_non_finite)


_loads_strict = loads_strict


def _fsync_parent_dir(path: Path) -> None:
    """Fsync parent directory on POSIX so os.replace/unlink directory entries are crash-durable."""
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        return
    try:
        dfd = os.open(str(path.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError as exc:
        ignored = (
            errno.EINVAL,
            errno.EBADF,
            errno.EROFS,
            errno.EACCES,
            errno.EPERM,
            getattr(errno, "ENOTSUP", errno.EINVAL),
            getattr(errno, "EOPNOTSUPP", errno.EINVAL),
        )
        if exc.errno not in ignored:
            raise
    finally:
        os.close(dfd)


def _restore_raw_bytes_atomic(path: Path, previous_bytes: bytes | None) -> None:
    if previous_bytes is None:
        path.unlink(missing_ok=True)
        _fsync_parent_dir(path)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.rb.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(previous_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        _fsync_parent_dir(path)
    finally:
        tmp_path.unlink(missing_ok=True)


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with fsync + os.replace + parent-dir fsync."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        _fsync_parent_dir(path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def _parse_semver(ver: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", str(ver or ""))
    return tuple(int(x) for x in nums[:3]) if nums else (0,)


def _b64u_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _decode_jwk_coord(val: Any) -> int | None:
    """Strictly decode a canonical 32-byte base64url P-256 coordinate (43 chars, zero trailing pad bits)."""
    if not isinstance(val, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", val):
        return None
    try:
        raw = base64.urlsafe_b64decode(val + "=")
    except Exception:
        return None
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != val:
        return None
    return int.from_bytes(raw, "big")


def _valid_p256_jwk(jwk: Any) -> bool:
    if not (isinstance(jwk, dict) and jwk.get("kty") == "EC" and jwk.get("crv") == "P-256"):
        return False
    if jwk.get("use") not in (None, "", "sig"):
        return False
    if jwk.get("alg") not in (None, "", "ES256"):
        return False
    key_ops = jwk.get("key_ops")
    if isinstance(key_ops, list) and "verify" not in key_ops:
        return False
    qx = _decode_jwk_coord(jwk.get("x"))
    qy = _decode_jwk_coord(jwk.get("y"))
    if qx is None or qy is None:
        return False
    if not (0 <= qx < _P and 0 <= qy < _P):
        return False
    return (qy * qy - (qx * qx * qx + _A * qx + _B)) % _P == 0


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


def _verify_es256_stdlib(message: bytes, raw_sig_64: bytes, jwk: dict[str, Any]) -> bool:
    if len(raw_sig_64) != 64 or not _valid_p256_jwk(jwk):
        return False
    r = int.from_bytes(raw_sig_64[:32], "big")
    s = int.from_bytes(raw_sig_64[32:], "big")
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    qx = _decode_jwk_coord(jwk.get("x"))
    qy = _decode_jwk_coord(jwk.get("y"))
    if qx is None or qy is None:
        return False
    if not (0 <= qx < _P and 0 <= qy < _P):
        return False
    if (qy * qy - (qx * qx * qx + _A * qx + _B)) % _P != 0:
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
    qx = _decode_jwk_coord(jwk.get("x"))
    qy = _decode_jwk_coord(jwk.get("y"))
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
    require_native_crypto: bool = False,
) -> bool:
    if require_native_crypto and not _HAS_CRYPTOGRAPHY:
        raise RuntimeError("Native cryptography backend required (--require-native-crypto)")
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


def _is_key_error_msg(err: str) -> bool:
    return any(
        tok in err
        for tok in ("UNKNOWN_KEY", "DUPLICATE_KID", "NON_CANONICAL_OR_INVALID_JWK", "KEY_ROLE_VIOLATION", "KEY_SEPARATION_VIOLATION")
    )


def _index_jwks_strict(
    jwks: Any,
    *,
    expected_role: str | None = None,
    require_role: bool = False,
) -> tuple[dict[str, dict[str, Any]] | None, str, int]:
    """Strictly index a JWKS object, rejecting duplicate kids, invalid/non-canonical P-256 keys, and role mismatches."""
    if not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        return None, "SIGNATURE_INVALID: malformed JWKS keys array", 11
    if not jwks["keys"]:
        return None, "UNKNOWN_KEY: JWKS contains no keys", 12
    keys_by_kid: dict[str, dict[str, Any]] = {}
    for entry in jwks["keys"]:
        if not isinstance(entry, dict):
            return None, "SIGNATURE_INVALID: JWKS entry must be an object", 11
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid.strip():
            return None, "UNKNOWN_KEY: JWKS entry missing non-empty string kid", 12
        if kid in keys_by_kid:
            return None, f"DUPLICATE_KID: duplicate kid {kid!r} in JWKS", 12
        if not _valid_p256_jwk(entry):
            return None, f"NON_CANONICAL_OR_INVALID_JWK: invalid or non-canonical P-256 JWK for kid {kid!r}", 12
        role = entry.get("ouroboros_role")
        if expected_role is not None:
            if role is None:
                if require_role:
                    return None, f"KEY_ROLE_VIOLATION: key {kid!r} missing required ouroboros_role {expected_role!r}", 12
            elif str(role) != expected_role:
                return None, f"KEY_ROLE_VIOLATION: key {kid!r} has role {role!r}, expected {expected_role!r}", 12
        keys_by_kid[kid] = entry
    return keys_by_kid, "OK", 0


def verify_dsse_envelope(
    bundle: dict[str, Any],
    jwks: dict[str, Any],
    *,
    force_stdlib: bool = False,
    require_native_crypto: bool = False,
    expected_role: str | None = None,
    require_role: bool = False,
) -> tuple[bool, str, dict[str, Any] | None, bytes | None, str | None, str | None, bytes | None]:
    """Verify DSSEv1 ES256 envelope; returns (ok, err, stmt, payload_bytes, payload_type, matched_kid, raw_sig)."""
    if not isinstance(bundle, dict) or not isinstance(jwks, dict):
        return False, "SIGNATURE_INVALID: malformed DSSE/JWKS object", None, None, None, None, None
    keys_by_kid, jwks_err, _ = _index_jwks_strict(jwks, expected_role=expected_role, require_role=require_role)
    if keys_by_kid is None:
        return False, jwks_err, None, None, None, None, None
    payload_type = bundle.get("payloadType")
    payload_b64 = bundle.get("payload")
    sigs = bundle.get("signatures") or []
    if not isinstance(payload_type, str) or not payload_type or not isinstance(payload_b64, str) or not isinstance(sigs, list) or not sigs:
        return False, "SIGNATURE_INVALID: malformed DSSE envelope", None, None, None, None, None
    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
        statement = loads_strict(payload_bytes.decode("utf-8"))
    except Exception as exc:
        return False, f"SIGNATURE_INVALID: invalid payload encoding ({exc})", None, None, None, None, None
    if not isinstance(statement, dict):
        return False, "SIGNATURE_INVALID: DSSE payload must be a JSON object", None, None, None, None, None

    pae = dsse_pae(payload_type, payload_bytes)
    unknown_only = True
    for entry in sigs:
        if not isinstance(entry, dict):
            continue
        kid = entry.get("keyid")
        jwk = keys_by_kid.get(kid) if isinstance(kid, str) else None
        if not jwk:
            continue
        unknown_only = False
        try:
            raw_sig = base64.b64decode(entry["sig"], validate=True)
        except Exception:
            continue
        if verify_es256(pae, raw_sig, jwk, force_stdlib=force_stdlib, require_native_crypto=require_native_crypto):
            return True, "OK", statement, payload_bytes, payload_type, str(kid), raw_sig
    if unknown_only:
        return False, "UNKNOWN_KEY: DSSE keyid not found in trusted JWKS", None, None, None, None, None
    return False, "SIGNATURE_INVALID: DSSE ES256 signature verification failed", None, None, None, None, None


def compute_revocation_snapshot_digest(revocations: dict[str, Any]) -> str:
    """Compute canonical v2 snapshot digest over integer/string revocation metadata."""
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
    canon = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(canon).hexdigest()


def _verify_revocations_manifest_code(
    revocations: dict[str, Any],
    jwks: dict[str, Any],
    *,
    force_stdlib: bool = False,
    require_native_crypto: bool = False,
    require_sequence: bool = False,
    require_key_roles: bool = False,
) -> tuple[bool, str, int]:
    """Verify ES256 signature, SHA-256 digest, and optional monotonic v2 metadata of revocations.json."""
    if not isinstance(revocations, dict) or revocations.get("schema") not in ("ouroboros.revocations.v1", "ouroboros.revocations.v2"):
        return False, "SIGNATURE_INVALID: invalid revocations.json schema", 10
    entries = revocations.get("entries")
    if not isinstance(entries, list):
        return False, "SIGNATURE_INVALID: revocations.json entries must be a list", 10
    if revocations.get("revocation_count") != len(entries):
        return False, "SIGNATURE_INVALID: revocations.json revocation_count mismatch", 14

    canon_entries = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    expected_sha = "0x" + hashlib.sha256(canon_entries.encode("utf-8")).hexdigest()
    if revocations.get("revocations_sha256") != expected_sha:
        return False, "SIGNATURE_INVALID: revocations.json SHA-256 integrity mismatch", 14

    gen_at = revocations.get("generated_at")
    if isinstance(gen_at, bool) or not isinstance(gen_at, int):
        return False, "SIGNATURE_INVALID: revocations.json missing integer generated_at", 10

    kid = revocations.get("signing_kid")
    sig_b64u = revocations.get("signature_b64u")
    keys_by_kid, jwks_err, jwks_code = _index_jwks_strict(
        jwks,
        expected_role="vendor_attestation",
        require_role=require_key_roles,
    )
    if keys_by_kid is None:
        return False, jwks_err, jwks_code
    jwk = keys_by_kid.get(kid) if isinstance(kid, str) else None
    if not jwk:
        return False, "UNKNOWN_KEY: revocations.json unknown signing_kid", 12
    if not isinstance(sig_b64u, str) or not sig_b64u:
        return False, "SIGNATURE_INVALID: revocations.json missing signature", 11

    try:
        raw_sig = _b64u_decode(sig_b64u)
    except Exception:
        return False, "SIGNATURE_INVALID: malformed revocations.json signature encoding", 11

    signed_msg = f"revocations:{gen_at}:{expected_sha}".encode("utf-8")
    if not verify_es256(signed_msg, raw_sig, jwk, force_stdlib=force_stdlib, require_native_crypto=require_native_crypto):
        return False, "SIGNATURE_INVALID: revocations.json ES256 signature verification failed", 11

    _v1_sunset_utc = 1798761600  # 2027-01-01T00:00:00Z
    v2_fields_present = any(
        revocations.get(k) is not None
        for k in ("sequence", "snapshot_digest", "snapshot_signature_b64u", "revoked_kids", "valid_until")
    )
    has_seq = "sequence" in revocations and revocations.get("sequence") is not None
    must_verify_v2 = (
        require_sequence
        or revocations.get("schema") == "ouroboros.revocations.v2"
        or gen_at >= _v1_sunset_utc
        or v2_fields_present
    )
    if must_verify_v2 and not has_seq:
        return False, "REVOCATION_ROLLBACK: revocations.json missing monotonic sequence for v2/2027+ enforcement", 15

    if must_verify_v2:
        if revocations.get("schema") not in ("ouroboros.revocations.v1", "ouroboros.revocations.v2"):
            return False, "SCHEMA_OR_SERIALIZATION_INVALID: invalid revocations.json schema", 10
        if isinstance(revocations.get("valid_until"), bool) or not isinstance(revocations.get("valid_until"), int):
            return False, "REVOCATION_ROLLBACK: revocations.json missing integer valid_until for v2", 15
        if not isinstance(revocations.get("revoked_kids"), list):
            return False, "REVOCATION_ROLLBACK: revocations.json missing revoked_kids list for v2", 15

    if must_verify_v2 or has_seq:
        seq = revocations.get("sequence")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq < 1:
            return False, "SIGNATURE_INVALID: invalid revocations.json sequence", 10
        min_ver = str(revocations.get("minimum_client_version") or "0.0.0")
        if not re.fullmatch(r"\d+\.\d+\.\d+", min_ver):
            return False, "SCHEMA_OR_SERIALIZATION_INVALID: invalid revocations.json minimum_client_version", 10
        if _parse_semver(CLIENT_VERSION) < _parse_semver(min_ver):
            return False, f"REVOCATION_ROLLBACK: client {CLIENT_VERSION} < minimum_client_version {min_ver}", 15
        exp_snap_sha = compute_revocation_snapshot_digest(revocations)
        if revocations.get("snapshot_digest") != exp_snap_sha:
            return False, "SIGNATURE_INVALID: revocations.json snapshot_digest mismatch", 14
        snap_sig_b64u = revocations.get("snapshot_signature_b64u")
        if not isinstance(snap_sig_b64u, str) or not snap_sig_b64u:
            return False, "SIGNATURE_INVALID: revocations.json missing snapshot_signature_b64u", 11
        try:
            snap_raw_sig = _b64u_decode(snap_sig_b64u)
        except Exception:
            return False, "SIGNATURE_INVALID: malformed snapshot_signature_b64u", 11
        prev_d_raw = revocations.get("previous_snapshot_digest")
        if prev_d_raw is not None and (not isinstance(prev_d_raw, str) or not re.fullmatch(r"0x[0-9a-f]{64}", prev_d_raw)):
            return False, "SCHEMA_OR_SERIALIZATION_INVALID: invalid previous_snapshot_digest", 10
        prev_d = prev_d_raw if prev_d_raw is not None else "genesis"
        v2_msg = f"revocations.v2:{seq}:{prev_d}:{gen_at}:{min_ver}:{exp_snap_sha}".encode("utf-8")
        if not verify_es256(v2_msg, snap_raw_sig, jwk, force_stdlib=force_stdlib, require_native_crypto=require_native_crypto):
            return False, "SIGNATURE_INVALID: revocations.json v2 monotonic signature failed", 11

    return True, "OK", 0




def verify_revocations_manifest(
    revocations: dict[str, Any],
    jwks: dict[str, Any],
    *,
    force_stdlib: bool = False,
    require_native_crypto: bool = False,
    require_sequence: bool = False,
) -> tuple[bool, str]:
    """2-tuple standalone wrapper around _verify_revocations_manifest_code."""
    ok, err, _ = _verify_revocations_manifest_code(
        revocations,
        jwks,
        force_stdlib=force_stdlib,
        require_native_crypto=require_native_crypto,
        require_sequence=require_sequence,
    )
    return ok, err


def _jwks_key_coordinates(jwks: dict[str, Any]) -> tuple[set[str], set[tuple[int, int]], bool, str]:
    kids: set[str] = set()
    coords: set[tuple[int, int]] = set()
    has_dup_kid = False
    invalid_err = ""
    for k in jwks.get("keys", []) if isinstance(jwks, dict) else []:
        if isinstance(k, dict):
            kid = k.get("kid")
            if kid:
                skid = str(kid)
                if skid in kids:
                    has_dup_kid = True
                kids.add(skid)
            qx = _decode_jwk_coord(k.get("x"))
            qy = _decode_jwk_coord(k.get("y"))
            if qx is not None and qy is not None:
                coords.add((qx, qy))
            else:
                # Also extract loose 32-byte coordinates so padded/non-canonical overlap is still caught as Exit 12
                try:
                    rx = _b64u_decode(str(k.get("x") or "").strip())
                    ry = _b64u_decode(str(k.get("y") or "").strip())
                    if len(rx) == 32 and len(ry) == 32:
                        coords.add((int.from_bytes(rx, "big"), int.from_bytes(ry, "big")))
                except Exception:
                    pass
                if not invalid_err:
                    invalid_err = f"NON_CANONICAL_OR_INVALID_JWK: invalid or non-canonical P-256 JWK for kid {kid!r}"
    return kids, coords, has_dup_kid, invalid_err


def _verify_enterprise_approval(
    enterprise_approval: dict[str, Any],
    enterprise_jwks: dict[str, Any],
    vendor_jwks: dict[str, Any],
    vendor_pae: bytes,
    vendor_sig: bytes,
    vendor_stmt: dict[str, Any],
    revocations: dict[str, Any] | None,
    now_ts: float,
    *,
    min_approvers: int = 2,
    force_stdlib: bool = False,
    require_native_crypto: bool = False,
    require_key_roles: bool = False,
) -> tuple[bool, str, int, str, int | None]:
    """Verify enterprise DSSE co-signature and return (ok, msg, sealed_code, risk_class, approved_checkpoint)."""
    v_kids, v_coords, v_dup, v_inv = _jwks_key_coordinates(vendor_jwks)
    e_kids, e_coords, e_dup, e_inv = _jwks_key_coordinates(enterprise_jwks)
    if v_dup or e_dup:
        return False, "DUPLICATE_KID: duplicate kid in JWKS", 12, "", None
    if v_kids & e_kids or v_coords & e_coords:
        return False, "KEY_SEPARATION_VIOLATION: enterprise key overlaps vendor key", 12, "", None
    if v_inv or e_inv:
        return False, v_inv or e_inv, 12, "", None

    ok, err, e_stmt, _, _, e_kid, _ = verify_dsse_envelope(
        enterprise_approval,
        enterprise_jwks,
        force_stdlib=force_stdlib,
        require_native_crypto=require_native_crypto,
        expected_role="enterprise_approval",
        require_role=require_key_roles,
    )
    if not ok or e_stmt is None:
        return False, f"ENTERPRISE_APPROVAL_INVALID: {err}", 12 if _is_key_error_msg(err) else 11, "", None

    if revocations is not None and e_kid:
        for rk in revocations.get("revoked_kids") or []:
            if isinstance(rk, dict) and rk.get("kid") == e_kid:
                return False, f"REVOKED: enterprise key '{e_kid}' is revoked", 13, "", None

    if e_stmt.get("predicateType") != "https://ouroboros-sentinel.dev/schemas/enterprise-approval/v1":
        return False, "ENTERPRISE_APPROVAL_INVALID: unexpected predicateType", 10, "", None

    e_subjs = e_stmt.get("subject") or []
    e_pred = e_stmt.get("predicate") or {}
    v_pred = vendor_stmt.get("predicate") or {}
    if not isinstance(e_subjs, list) or not e_subjs or not isinstance(e_pred, dict):
        return False, "ENTERPRISE_APPROVAL_INVALID: malformed subject or predicate", 10, "", None

    exp_pae_sha = hashlib.sha256(vendor_pae).hexdigest()
    got_pae_sha = str(((e_subjs[0] or {}).get("digest") or {}).get("sha256") or "").strip().lower().removeprefix("0x")
    if got_pae_sha != exp_pae_sha:
        return False, "ENTERPRISE_APPROVAL_INVALID: vendor PAE digest mismatch", 14, "", None

    exp_sig_sha = hashlib.sha256(vendor_sig).hexdigest()
    got_sig_sha = str(e_pred.get("vendor_signature_sha256") or "").strip().lower().removeprefix("0x")
    if got_sig_sha != exp_sig_sha:
        return False, "ENTERPRISE_APPROVAL_INVALID: vendor signature digest mismatch", 14, "", None

    if e_pred.get("repository") != v_pred.get("repository") or e_pred.get("vendor_nonce") != v_pred.get("nonce"):
        return False, "ENTERPRISE_APPROVAL_INVALID: repository or nonce mismatch", 14, "", None

    nb = e_pred.get("not_before")
    na = e_pred.get("not_after")
    if isinstance(nb, bool) or isinstance(na, bool) or not isinstance(nb, (int, float)) or not isinstance(na, (int, float)):
        return False, "ENTERPRISE_APPROVAL_INVALID: missing numeric not_before/not_after", 10, "", None
    if now_ts < float(nb) or now_ts > float(na):
        return False, f"ENTERPRISE_APPROVAL_EXPIRED: window [{nb}, {na}] vs now={int(now_ts)}", 13, "", None

    approvers = e_pred.get("approvers")
    if not isinstance(approvers, list) or len({str(a).strip() for a in approvers if str(a).strip()}) < min_approvers:
        return False, f"INSUFFICIENT_APPROVALS: at least {min_approvers} distinct approvers required", 23, "", None

    min_rev_seq = e_pred.get("minimum_revocation_sequence")
    if type(min_rev_seq) is not int or min_rev_seq < 0:
        return False, "ENTERPRISE_APPROVAL_INVALID: minimum_revocation_sequence is mandatory (non-negative integer)", 23, "", None
    if revocations is None:
        if min_rev_seq > 0:
            return False, f"REVOCATION_ROLLBACK: revocations.json required for minimum_revocation_sequence={min_rev_seq}", 15, "", None
    else:
        rev_seq = revocations.get("sequence")
        if type(rev_seq) is not int or rev_seq < min_rev_seq:
            return False, f"REVOCATION_ROLLBACK: revocation sequence {rev_seq} < required {min_rev_seq}", 15, "", None

    raw_ckpt = e_pred.get("approved_revocation_checkpoint")
    approved_ckpt: int | None = None
    if raw_ckpt is not None:
        if type(raw_ckpt) is not int or raw_ckpt < 1:
            return False, "ENTERPRISE_APPROVAL_INVALID: approved_revocation_checkpoint must be a positive integer", 10, "", None
        approved_ckpt = raw_ckpt

    risk_class = str(e_pred.get("risk_class") or "medium").lower()
    if risk_class not in ("low", "medium", "high", "critical"):
        return False, f"ENTERPRISE_APPROVAL_INVALID: unknown risk_class {risk_class!r}", 10, "", None

    return True, "OK", 0, risk_class, approved_ckpt


def _read_boot_id() -> str:
    boot_file = Path("/proc/sys/kernel/random/boot_id")
    if boot_file.is_file():
        try:
            return boot_file.read_text(encoding="utf-8").strip()
        except Exception:
            pass
    return f"platform:{sys.platform}"


@contextlib.contextmanager
def _exclusive_state_lock(state_path: Path) -> Iterator[None]:
    """Acquire an exclusive OS-level lockfile around HWM state reads and atomic writes."""
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = Path(f"{state_path}.lock")
    acquired = False
    for _ in range(40):
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, f"{os.getpid()}:{int(time.time())}\n".encode("ascii"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                if time.time() - lock_path.stat().st_mtime > 30.0:
                    lock_path.unlink(missing_ok=True)
                    continue
            except Exception:
                pass
            time.sleep(0.05)
    if not acquired:
        raise RuntimeError(f"STATE_LOCK_CONTENTION: unable to acquire exclusive lock {lock_path}")
    try:
        yield
    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except Exception:
            pass


def _append_hwm_audit(state_path: Path, entry: dict[str, Any]) -> None:
    audit_path = Path(f"{state_path}.audit.jsonl")
    line = (json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    fd = os.open(str(audit_path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_revocation_witness(cmd: list[str]) -> tuple[bool, int, str, str]:
    """Read (ok, seq, snapshot_digest, err) from external monotonic witness command."""
    try:
        proc = subprocess.run([*cmd, "read"], capture_output=True, text=True, timeout=15, check=False)
    except Exception as exc:
        return False, 0, "", f"STATE_MONOTONIC_CMD_FAILED: {exc}"
    if proc.returncode != 0:
        return False, 0, "", f"STATE_MONOTONIC_CMD_FAILED: read exited {proc.returncode}: {proc.stderr.strip()}"
    out = proc.stdout.strip()
    if not out:
        return True, 0, "", "OK"
    try:
        if out.lstrip().startswith("{"):
            obj = loads_strict(out)
            if not isinstance(obj, dict):
                return False, 0, "", "STATE_MONOTONIC_CMD_INVALID: witness JSON must be an object"
            val = obj.get("revocation_sequence", 0)
            if type(val) is not int or val < 0:
                return False, 0, "", "STATE_MONOTONIC_CMD_INVALID: revocation_sequence must be non-negative int"
            dig = str(obj.get("snapshot_digest") or "").strip().lower()
            if val > 0 and not re.fullmatch(r"0x[0-9a-f]{64}", dig):
                return False, 0, "", "STATE_MONOTONIC_CMD_INVALID: witness revocation_sequence > 0 missing valid snapshot_digest"
            return True, val, dig, "OK"
        val = int(out)
        if val < 0:
            return False, 0, "", "STATE_MONOTONIC_CMD_INVALID: negative witness sequence"
        if val > 0:
            return False, 0, "", "STATE_MONOTONIC_CMD_INVALID: witness must return JSON with revocation_sequence and snapshot_digest"
        return True, 0, "", "OK"
    except Exception as exc:
        return False, 0, "", f"STATE_MONOTONIC_CMD_INVALID: {exc}"


def _write_monotonic_witness(cmd: list[str], payload: dict[str, Any]) -> tuple[bool, str]:
    try:
        proc = subprocess.run(
            [*cmd, "write"],
            input=json.dumps(payload, sort_keys=True, separators=(",", ":")),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except Exception as exc:
        return False, f"STATE_MONOTONIC_CMD_FAILED: {exc}"
    if proc.returncode != 0:
        return False, f"STATE_MONOTONIC_CMD_FAILED: write exited {proc.returncode}: {proc.stderr.strip()}"
    return True, "OK"


def _check_and_update_revocation_hwm(
    revocations: dict[str, Any],
    state_path: Path,
    now_ts: float,
    statement_issued_at: float,
    *,
    init_state: bool = False,
    require_existing_state: bool = False,
    jwks: dict[str, Any] | None = None,
    force_stdlib: bool = False,
    require_native_crypto: bool = False,
    approved_checkpoint_seq: int | None = None,
    monotonic_state_cmd: list[str] | None = None,
) -> tuple[bool, str, int]:
    """Verify monotonic sequence & anti-clock-rollback against persistent HWM state."""
    seq = int(revocations["sequence"])
    gen_at = int(revocations["generated_at"])
    snap_digest = str(revocations["snapshot_digest"])
    prev_digest = revocations.get("previous_snapshot_digest")

    try:
        with _exclusive_state_lock(state_path):
            txn_path = Path(f"{state_path}.txn.json")
            rec_path = Path(f"{state_path}.recovery_required.json")
            if rec_path.exists() or txn_path.exists():
                if not monotonic_state_cmd:
                    return False, "OS_WITNESS_RECOVERY_REQUIRED: pending witness transaction requires --monotonic-state-cmd to reconcile", 22
                j_src = rec_path if rec_path.exists() else txn_path
                try:
                    j_doc = loads_strict(j_src.read_text(encoding="utf-8"))
                except Exception as exc:
                    return False, f"OS_WITNESS_RECOVERY_REQUIRED: unreadable witness journal ({exc})", 22
                rj_ok, rj_seq, rj_dig, rj_err = _read_revocation_witness(monotonic_state_cmd)
                if not rj_ok:
                    atomic_write_json(rec_path, j_doc)
                    return False, f"OS_WITNESS_RECOVERY_REQUIRED: {rj_err}", 22
                c_seq = j_doc.get("candidate_seq")
                c_dig = str(j_doc.get("candidate_digest") or "")
                p_seq = j_doc.get("pre_seq")
                p_dig = str(j_doc.get("pre_digest") or "")
                if (rj_seq, rj_dig) == (c_seq, c_dig):
                    atomic_write_json(state_path, j_doc["candidate_hwm"])
                    _append_hwm_audit(state_path, {"action": "recover_forward", "prev_sequence": p_seq, "new_sequence": c_seq, "snapshot_digest": c_dig, "ts": int(now_ts)})
                elif (rj_seq, rj_dig) == (p_seq, p_dig):
                    prev_b64 = j_doc.get("prev_hwm_b64")
                    _restore_raw_bytes_atomic(state_path, base64.b64decode(prev_b64) if isinstance(prev_b64, str) else None)
                else:
                    atomic_write_json(rec_path, j_doc)
                    return False, f"OS_WITNESS_RECOVERY_REQUIRED: witness ({rj_seq}, {rj_dig}) matches neither pre-state nor candidate", 22
                txn_path.unlink(missing_ok=True)
                rec_path.unlink(missing_ok=True)
                _fsync_parent_dir(state_path)

            if init_state and state_path.exists():
                return False, f"ANTI_ROLLBACK_VIOLATION: HWM state already exists ({state_path}); --init-revocation-state cannot overwrite existing state", 15

            hwm: dict[str, Any] = {}
            prev_hwm_bytes: bytes | None = None
            if state_path.exists():
                try:
                    prev_hwm_bytes = state_path.read_bytes()
                    hwm = loads_strict(prev_hwm_bytes.decode("utf-8"))
                except Exception as exc:
                    return False, f"STATE_CORRUPT: unreadable revocation HWM ({exc})", 22
            elif require_existing_state and not init_state:
                return False, f"STATE_MISSING: revocation HWM state file missing ({state_path}); initialize explicitly with --init-revocation-state", 22

            high_seq = int(hwm.get("highest_sequence") or 0)
            high_digest = str(hwm.get("highest_snapshot_digest") or "")
            high_gen = int(hwm.get("highest_generated_at") or 0)
            prev_wall = float(hwm.get("max_observed_utc") or 0.0)
            prev_mono = float(hwm.get("last_monotonic_sec") or 0.0)
            prev_boot = str(hwm.get("boot_id") or "")
            cum_mono = float(hwm.get("cumulative_monotonic_sec") or 0.0)
            cur_boot = _read_boot_id()
            cur_mono = time.monotonic()

            w_seq = 0
            w_dig = ""
            if monotonic_state_cmd:
                w_ok, w_seq, w_dig, w_err = _read_revocation_witness(monotonic_state_cmd)
                if not w_ok:
                    return False, w_err, 22
                if init_state and w_seq > 0:
                    return False, f"HWM_STATE_RESTORE_DETECTED: monotonic witness already at seq {w_seq} on --init-revocation-state", 15
                if w_seq > high_seq:
                    return False, f"HWM_STATE_RESTORE_DETECTED: local HWM seq {high_seq} < monotonic witness {w_seq}", 15
                if w_seq > 0 and w_seq == high_seq and w_dig != high_digest:
                    return False, f"HWM_WITNESS_DIGEST_MISMATCH: local HWM digest {high_digest} != monotonic witness digest {w_dig} at seq {w_seq}", 15
                if w_seq > 0 and seq == w_seq and snap_digest != w_dig:
                    return False, f"WITNESS_EQUIVOCATION: candidate digest {snap_digest} != monotonic witness digest {w_dig} at seq {seq}", 15

            if prev_boot == cur_boot and prev_mono > 0 and cur_mono > prev_mono:
                elapsed_mono = cur_mono - prev_mono
                if now_ts < (prev_wall + elapsed_mono - 5.0):
                    return False, (
                        f"CLOCK_FREEZE_OR_ROLLBACK: wall clock advanced {now_ts - prev_wall:.1f}s "
                        f"< monotonic elapsed {elapsed_mono:.1f}s"
                    ), 19

            observed_floor = max(prev_wall, float(gen_at), float(statement_issued_at))
            if now_ts < observed_floor - 60.0:
                return False, f"CLOCK_ROLLBACK_DETECTED: now={int(now_ts)} < floor={int(observed_floor)}", 19

            if seq < high_seq or gen_at < high_gen:
                return False, f"REVOCATION_ROLLBACK: seq {seq} < HWM {high_seq}", 15
            if seq == high_seq:
                if snap_digest != high_digest:
                    return False, f"REVOCATION_EQUIVOCATION: seq {seq} digest mismatch", 15
            elif seq == high_seq + 1 and high_digest:
                if prev_digest != high_digest:
                    return False, f"REVOCATION_CHAIN_BROKEN: previous_snapshot_digest mismatch at seq {seq}", 15
            elif seq > high_seq + 1 and high_seq > 0:
                if not prev_digest:
                    return False, f"REVOCATION_CHAIN_BROKEN: missing previous_snapshot_digest on jump to seq {seq}", 15
                chain_proof = revocations.get("chain_proof")
                chain_verified = False
                if isinstance(chain_proof, list) and jwks is not None and len(chain_proof) == (seq - high_seq - 1):
                    link_digest = high_digest
                    chain_verified = True
                    for offset, step_snap in enumerate(chain_proof, start=1):
                        exp_step_seq = high_seq + offset
                        if not isinstance(step_snap, dict) or step_snap.get("sequence") != exp_step_seq:
                            chain_verified = False
                            break
                        if step_snap.get("previous_snapshot_digest") != link_digest:
                            chain_verified = False
                            break
                        s_ok, _, _ = _verify_revocations_manifest_code(
                            step_snap,
                            jwks,
                            force_stdlib=force_stdlib,
                            require_native_crypto=require_native_crypto,
                            require_sequence=True,
                        )
                        if not s_ok:
                            chain_verified = False
                            break
                        link_digest = str(step_snap.get("snapshot_digest") or "")
                    if chain_verified and link_digest != prev_digest:
                        chain_verified = False
                checkpoint_verified = (approved_checkpoint_seq is not None and approved_checkpoint_seq == seq)
                if require_existing_state and not (chain_verified or checkpoint_verified):
                    return False, f"REVOCATION_UNJUSTIFIED_SEQUENCE_JUMP: jump {high_seq} -> {seq} lacks verifiable chain_proof or signed enterprise checkpoint", 15

            delta_mono = (cur_mono - prev_mono) if (prev_boot == cur_boot and prev_mono > 0 and cur_mono >= prev_mono) else 0.0
            new_hwm = {
                "schema": "ouroboros.revocation_hwm.v1",
                "boot_id": cur_boot,
                "highest_sequence": seq,
                "highest_snapshot_digest": snap_digest,
                "highest_generated_at": gen_at,
                "max_observed_utc": max(observed_floor, now_ts),
                "last_monotonic_sec": cur_mono,
                "cumulative_monotonic_sec": round(cum_mono + delta_mono, 3),
            }
            if monotonic_state_cmd:
                txn_doc = {
                    "schema": "ouroboros.hwm_txn.v1",
                    "pre_seq": w_seq,
                    "pre_digest": w_dig,
                    "candidate_seq": seq,
                    "candidate_digest": snap_digest,
                    "prev_hwm_b64": base64.b64encode(prev_hwm_bytes).decode("ascii") if prev_hwm_bytes is not None else None,
                    "candidate_hwm": new_hwm,
                }
                try:
                    atomic_write_json(txn_path, txn_doc)
                    atomic_write_json(state_path, new_hwm)
                except Exception as exc:
                    txn_path.unlink(missing_ok=True)
                    _fsync_parent_dir(state_path)
                    return False, f"STATE_PERSISTENCE_FAILED: {exc}", 22

                w_ok, w_err = _write_monotonic_witness(
                    monotonic_state_cmd,
                    {"revocation_sequence": seq, "snapshot_digest": snap_digest},
                )
                r_ok, r_seq, r_dig, r_err = _read_revocation_witness(monotonic_state_cmd)
                if r_ok and r_seq == seq and r_dig == snap_digest:
                    txn_path.unlink(missing_ok=True)
                    _fsync_parent_dir(state_path)
                elif (not w_ok) and r_ok and r_seq == w_seq and r_dig == w_dig:
                    rb_err = ""
                    try:
                        _restore_raw_bytes_atomic(state_path, prev_hwm_bytes)
                        txn_path.unlink(missing_ok=True)
                        _fsync_parent_dir(state_path)
                    except Exception as rb_exc:
                        rb_err = f"; HWM_ROLLBACK_FAILED: {rb_exc}"
                    if rb_err:
                        return False, f"{w_err}{rb_err}", 22
                    return False, f"{w_err}; local HWM restored", 22
                else:
                    try:
                        atomic_write_json(rec_path, txn_doc)
                        txn_path.unlink(missing_ok=True)
                        _fsync_parent_dir(state_path)
                    except Exception as rec_exc:
                        return False, f"OS_WITNESS_RECOVERY_REQUIRED: witness state ambiguous and journal write failed ({rec_exc})", 22
                    return False, (
                        f"OS_WITNESS_RECOVERY_REQUIRED: witness write/read ambiguous "
                        f"(write_ok={w_ok}, read_ok={r_ok}, read_seq={r_seq}, err={r_err})"
                    ), 22
            else:
                try:
                    atomic_write_json(state_path, new_hwm)
                except Exception as exc:
                    return False, f"STATE_PERSISTENCE_FAILED: {exc}", 22

            try:
                _append_hwm_audit(
                    state_path,
                    {
                        "action": "init" if init_state else "verify",
                        "prev_sequence": high_seq,
                        "new_sequence": seq,
                        "snapshot_digest": snap_digest,
                        "ts": int(now_ts),
                    },
                )
            except Exception as exc:
                return False, f"STATE_PERSISTENCE_FAILED: {exc}", 22
            return True, "OK", 0
    except RuntimeError as exc:
        return False, str(exc), 22


def verify_rules_manifest(
    rules_manifest: dict[str, Any],
    jwks: dict[str, Any],
    *,
    revocations: dict[str, Any] | None = None,
    force_stdlib: bool = False,
    require_native_crypto: bool = False,
    require_key_roles: bool = False,
) -> tuple[bool, str, int, str]:
    """Verify DSSE or legacy signed rules-manifest and return (ok, msg, sealed_code, normalized_digest)."""
    if not isinstance(rules_manifest, dict):
        return False, "SCHEMA_OR_SERIALIZATION_INVALID: rules_manifest must be a JSON object", 10, ""

    body: dict[str, Any]
    rm_kid: str | None = None
    if "payloadType" in rules_manifest and "signatures" in rules_manifest:
        ok, err, rm_stmt, _, rm_ptype, rm_kid, _ = verify_dsse_envelope(
            rules_manifest,
            jwks,
            force_stdlib=force_stdlib,
            require_native_crypto=require_native_crypto,
            expected_role="vendor_attestation",
            require_role=require_key_roles,
        )
        if not ok or rm_stmt is None:
            return False, err, (12 if _is_key_error_msg(err) else 11), ""
        if rm_ptype == "application/vnd.ouroboros.rules-manifest+json":
            body = rm_stmt
        elif rm_ptype == "application/vnd.in-toto+json" and rm_stmt.get("_type") == "https://in-toto.io/Statement/v1":
            pred = rm_stmt.get("predicate")
            if not isinstance(pred, dict):
                return False, "SCHEMA_OR_SERIALIZATION_INVALID: rules-manifest Statement missing predicate", 10, ""
            body = pred
        else:
            return False, f"SCHEMA_OR_SERIALIZATION_INVALID: unexpected rules-manifest DSSE payloadType {rm_ptype!r}", 10, ""
        rm_dig = str(body.get("rules_manifest_digest") or "").strip()
        if not rm_dig:
            return False, "SCHEMA_OR_SERIALIZATION_INVALID: rules-manifest DSSE missing rules_manifest_digest", 10, ""
    else:
        rm_kid_raw = rules_manifest.get("signing_kid")
        rm_sig = rules_manifest.get("signature_b64u")
        rm_dig = str(rules_manifest.get("rules_manifest_digest") or "").strip()
        rm_keys, rm_jerr, rm_jcode = _index_jwks_strict(
            jwks,
            expected_role="vendor_attestation",
            require_role=require_key_roles,
        )
        if rm_keys is None:
            return False, rm_jerr, rm_jcode, ""
        rm_jwk = rm_keys.get(rm_kid_raw) if isinstance(rm_kid_raw, str) else None
        if not rm_jwk or not isinstance(rm_sig, str) or not rm_dig:
            return False, "SIGNATURE_INVALID: rules-manifest missing signing_kid, digest, or signature", 11, ""
        rm_kid = rm_kid_raw
        try:
            rm_raw_sig = _b64u_decode(rm_sig)
        except Exception:
            return False, "SIGNATURE_INVALID: malformed rules-manifest signature", 11, ""
        rm_msg = f"rules-manifest:ORS-1.1:{rm_dig}".encode("utf-8")
        if not verify_es256(rm_msg, rm_raw_sig, rm_jwk, force_stdlib=force_stdlib, require_native_crypto=require_native_crypto):
            return False, "SIGNATURE_INVALID: rules-manifest ES256 signature verification failed", 11, ""
        body = rules_manifest

    if revocations is not None and rm_kid:
        for rk in revocations.get("revoked_kids") or []:
            if isinstance(rk, dict) and rk.get("kid") == rm_kid:
                return False, f"REVOKED: rules-manifest signing key '{rm_kid}' is revoked", 13, ""

    want_rm = rm_dig.lower().removeprefix("0x")
    if "rules" in body:
        rules_list = body.get("rules")
        if not isinstance(rules_list, list):
            return False, "SCHEMA_OR_SERIALIZATION_INVALID: rules-manifest rules must be a list", 10, ""
        if "rule_count" in body and body.get("rule_count") != len(rules_list):
            return False, "ARTIFACT_MISMATCH: rules-manifest rule_count mismatch", 14, ""
        calc_dig = hashlib.sha256(json.dumps(rules_list, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        if calc_dig != want_rm:
            return False, f"ARTIFACT_MISMATCH: rules-manifest rules SHA-256 mismatch (computed={calc_dig}, declared={want_rm})", 14, ""

    return True, "OK", 0, want_rm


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
    require_native_crypto: bool = False,
    enterprise_jwks: dict[str, Any] | None = None,
    enterprise_approval: dict[str, Any] | None = None,
    revocation_state_path: Path | None = None,
    freshness_policy: str = "legacy",
    allow_degraded: bool = False,
    exit_profile: str = "legacy",
    min_approvers: int = 2,
    init_revocation_state: bool = False,
    rules_manifest: dict[str, Any] | None = None,
    monotonic_state_cmd: list[str] | None = None,
    require_monotonic_witness: bool = False,
    require_key_roles: bool = False,
) -> tuple[int, str, dict[str, Any] | None]:
    now_ts = time.time() if now is None else float(now)

    if exit_profile not in ("legacy", "sealed"):
        return (16, f"SEALED_POLICY_VIOLATION: invalid exit_profile {exit_profile!r}", None)
    if exit_profile == "sealed":
        freshness_policy = "sealed-72h"
        if allow_missing_revocations or allow_failed_audit:
            return (16, "SEALED_POLICY_VIOLATION: sealed profile prohibits allow_missing_revocations and allow_failed_audit", None)

    def _ret(legacy_code: int, sealed_code: int, message: str, stmt: dict[str, Any] | None) -> tuple[int, str, dict[str, Any] | None]:
        code = sealed_code if exit_profile == "sealed" else legacy_code
        return (code, message, stmt)

    try:
        ok, err, statement, payload_bytes, payload_type, v_kid, v_sig = verify_dsse_envelope(
            bundle,
            jwks,
            force_stdlib=force_stdlib,
            require_native_crypto=require_native_crypto,
            expected_role="vendor_attestation",
            require_role=require_key_roles,
        )
    except RuntimeError as exc:
        return _ret(2, 22, str(exc), None)

    if not ok or statement is None or payload_bytes is None or payload_type is None or v_sig is None:
        return _ret(2, 12 if _is_key_error_msg(err) else 11, err, None)

    if payload_type != "application/vnd.in-toto+json":
        return _ret(2, 10, f"SCHEMA_OR_SERIALIZATION_INVALID: unexpected DSSE payloadType {payload_type!r}", statement)
    if statement.get("_type") != "https://in-toto.io/Statement/v1":
        return _ret(2, 10, f"SCHEMA_OR_SERIALIZATION_INVALID: unexpected in-toto _type {statement.get('_type')!r}", statement)
    v_ptype = statement.get("predicateType")
    if v_ptype not in (
        "https://ouroboros-sentinel.dev/schemas/mcp-trust/v1",
        "https://ouroboros-sentinel.dev/attestation/v1",
    ):
        return _ret(2, 10, f"SCHEMA_OR_SERIALIZATION_INVALID: unexpected predicateType {v_ptype!r}", statement)

    v_pred = statement.get("predicate")
    if not isinstance(v_pred, dict):
        return _ret(2, 10, "SCHEMA_OR_SERIALIZATION_INVALID: statement missing predicate object", statement)
    raw_nonce = v_pred.get("nonce")
    if isinstance(raw_nonce, bool) or not isinstance(raw_nonce, int) or raw_nonce < 1:
        return _ret(2, 10, "SCHEMA_OR_SERIALIZATION_INVALID: predicate.nonce must be a positive integer", statement)
    raw_issued = v_pred.get("issued_at")
    if isinstance(raw_issued, bool) or not isinstance(raw_issued, (int, float)):
        return _ret(2, 10, "SCHEMA_OR_SERIALIZATION_INVALID: non-numeric predicate.issued_at", statement)

    if rules_manifest is not None:
        rm_ok, rm_err, rm_sealed, want_rm = verify_rules_manifest(
            rules_manifest,
            jwks,
            revocations=revocations,
            force_stdlib=force_stdlib,
            require_native_crypto=require_native_crypto,
            require_key_roles=require_key_roles,
        )
        if not rm_ok:
            rm_legacy = {10: 2, 11: 2, 12: 2, 13: 4, 14: 5}.get(rm_sealed, 2)
            return _ret(rm_legacy, rm_sealed, rm_err, statement)
        got_rm = str(v_pred.get("rules_manifest_digest") or "").lower().removeprefix("0x")
        if not got_rm or got_rm != want_rm:
            return _ret(5, 14, f"SUBJECT_MISMATCH: rules_manifest_digest mismatch (passport={got_rm or 'none'}, manifest={want_rm})", statement)

    if revocations is None:
        if not allow_missing_revocations:
            return _ret(4, 13, "REVOCATION_LIST_REQUIRED: pass revocations.json (or --allow-missing-revocations)", statement)
    else:
        try:
            rev_ok, rev_err, rev_sealed = _verify_revocations_manifest_code(
                revocations,
                jwks,
                force_stdlib=force_stdlib,
                require_native_crypto=require_native_crypto,
                require_sequence=(
                    revocation_state_path is not None
                    or exit_profile == "sealed"
                    or freshness_policy == "sealed-72h"
                ),
                require_key_roles=require_key_roles,
            )
        except RuntimeError as exc:
            return _ret(2, 22, str(exc), None)
        if not rev_ok:
            return _ret(4 if rev_sealed == 15 else 2, rev_sealed, rev_err, None)

        if v_kid:
            for rk in revocations.get("revoked_kids") or []:
                if isinstance(rk, dict) and rk.get("kid") == v_kid:
                    return _ret(4, 13, f"REVOKED: vendor signing key '{v_kid}' is revoked", statement)

    # Dual-trust enterprise co-signature (INV-01) — enforced BEFORE HWM state writes
    risk_class = "medium"
    approved_ckpt: int | None = None
    if exit_profile == "sealed" and (enterprise_jwks is None or enterprise_approval is None):
        return _ret(7, 23, "ENTERPRISE_APPROVAL_REQUIRED: sealed profile requires both --enterprise-key and --enterprise-approval", statement)
    if (enterprise_jwks is not None) != (enterprise_approval is not None):
        return _ret(7, 23, "ENTERPRISE_APPROVAL_REQUIRED: pass both --enterprise-key and --enterprise-approval", statement)
    if enterprise_jwks is not None and enterprise_approval is not None:
        pae = dsse_pae(payload_type, payload_bytes)
        ent_ok, ent_err, ent_sealed, risk_class, approved_ckpt = _verify_enterprise_approval(
            enterprise_approval,
            enterprise_jwks,
            jwks,
            pae,
            v_sig,
            statement,
            revocations,
            now_ts,
            min_approvers=min_approvers,
            force_stdlib=force_stdlib,
            require_native_crypto=require_native_crypto,
            require_key_roles=require_key_roles,
        )
        if not ent_ok:
            return _ret(7, ent_sealed, ent_err, statement)

    # Monotonic Revocation High-Water Mark (INV-05)
    if require_monotonic_witness and not monotonic_state_cmd:
        return _ret(4, 22, "STATE_MONOTONIC_WITNESS_REQUIRED: --require-monotonic-witness requires --monotonic-state-cmd", statement)
    if exit_profile == "sealed" and revocation_state_path is None:
        return _ret(4, 22, "STATE_MISSING: sealed profile requires --revocation-state", statement)
    if revocations is not None and revocation_state_path is not None:
        stmt_issued = float(raw_issued)
        hwm_ok, hwm_err, hwm_sealed = _check_and_update_revocation_hwm(
            revocations,
            revocation_state_path,
            now_ts,
            stmt_issued,
            init_state=init_revocation_state,
            require_existing_state=(exit_profile == "sealed" or freshness_policy == "sealed-72h"),
            jwks=jwks,
            force_stdlib=force_stdlib,
            require_native_crypto=require_native_crypto,
            approved_checkpoint_seq=approved_ckpt,
            monotonic_state_cmd=monotonic_state_cmd,
        )
        if not hwm_ok:
            return _ret(4, hwm_sealed, hwm_err, statement)

    # Freshness evaluation (legacy 168h vs sealed-72h 4-state policy)
    freshness_state = "NORMAL"
    if revocations is not None:
        gen_at = float(revocations["generated_at"])
        if freshness_policy == "sealed-72h":
            if gen_at > now_ts + 300.0:
                return _ret(4, 19, "CLOCK_ROLLBACK_DETECTED: revocations.json generated_at is in the future", statement)
            valid_until = revocations.get("valid_until")
            if isinstance(valid_until, (int, float)) and not isinstance(valid_until, bool):
                if now_ts > float(valid_until):
                    return _ret(4, 13, f"REVOCATION_EXPIRED: revocations.json valid_until={valid_until} exceeded", statement)
            age_h = (now_ts - gen_at) / 3600.0
            if age_h > 72.0:
                return _ret(4, 13, f"REVOCATION_EXPIRED: revocations.json is {age_h:.1f}h old (>72h sealed limit)", statement)
            if age_h > 48.0:
                freshness_state = "DEGRADED"
                if not (allow_degraded and risk_class == "low"):
                    return _ret(
                        4,
                        13,
                        f"REVOCATION_DEGRADED: revocations.json is {age_h:.1f}h old (48-72h requires --allow-degraded + low-risk approval)",
                        statement,
                    )
            elif age_h > 24.0:
                freshness_state = "WARNING"
        elif max_revocation_age_hours is not None and max_revocation_age_hours > 0:
            age_sec = now_ts - gen_at
            if age_sec > float(max_revocation_age_hours) * 3600.0:
                return _ret(
                    4,
                    13,
                    f"REVOCATION_LIST_STALE: revocations.json is {age_sec / 3600.0:.1f}h old (max {max_revocation_age_hours}h)",
                    statement,
                )

    predicate = statement.get("predicate") or {}
    expires_at = predicate.get("expires_at")
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        return _ret(3, 13, "EXPIRED: attestation missing required expires_at timestamp", statement)
    if now_ts > float(expires_at):
        return _ret(3, 13, f"EXPIRED: attestation expired at {expires_at} (now={int(now_ts)})", statement)

    nonce = predicate.get("nonce")
    if predicate.get("revoked") is True:
        return _ret(4, 13, f"REVOKED: attestation nonce #{nonce} is marked revoked", statement)

    if revocations is not None:
        for rev in revocations.get("entries") or []:
            if nonce is not None and rev.get("nonce") == nonce:
                reason = rev.get("reason_code", "REVOKED")
                return _ret(4, 13, f"REVOKED: nonce #{nonce} listed in revocations.json ({reason})", statement)

    if not allow_failed_audit and predicate.get("audit_passed") is not True:
        return _ret(6, 16, f"AUDIT_FAILED: attestation nonce #{nonce} has audit_passed={predicate.get('audit_passed')}", statement)

    subjects = statement.get("subject") or []
    subj_digest = (subjects[0].get("digest") or {}) if subjects else {}

    if expected_sha256:
        want_sha = expected_sha256.strip().lower().removeprefix("0x")
        actual_sha = str(subj_digest.get("sha256") or "").strip().lower().removeprefix("0x")
        if actual_sha != want_sha:
            return _ret(5, 14, f"SUBJECT_MISMATCH: expected sha256 {want_sha}, got {actual_sha}", statement)

    if expected_commit:
        want_c = expected_commit.strip().lower()
        actual_c = str(subj_digest.get("gitCommit") or predicate.get("git_commit") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}", actual_c) or actual_c != want_c:
            return _ret(5, 14, f"SUBJECT_MISMATCH: expected commit {want_c}, got {actual_c or 'none'}", statement)

    if expected_artifact_sha256:
        want_a256 = expected_artifact_sha256.strip().lower().removeprefix("0x")
        bound_256 = {
            str((s.get("digest") or {}).get("sha256") or "").strip().lower().removeprefix("0x")
            for s in subjects
            if isinstance(s, dict)
        }
        if want_a256 not in bound_256:
            return _ret(5, 14, f"SUBJECT_MISMATCH: artifact sha256 {want_a256} not bound in DSSE subjects", statement)

    if expected_artifact_sha512:
        want_a512 = expected_artifact_sha512.strip().lower().removeprefix("0x")
        bound_512 = {
            str((s.get("digest") or {}).get("sha512") or "").strip().lower().removeprefix("0x")
            for s in subjects
            if isinstance(s, dict)
        }
        if want_a512 not in bound_512:
            return _ret(5, 14, f"SUBJECT_MISMATCH: artifact sha512 {want_a512} not bound in DSSE subjects", statement)

    backend = "cryptography-openssl" if (_HAS_CRYPTOGRAPHY and not force_stdlib) else "python-stdlib-p256"
    if exit_profile == "sealed":
        if monotonic_state_cmd is None:
            return (
                0,
                f"VALID [OS-LOCAL-HWM-NON-SEALED] ({backend}+enterprise-cosigned+local-hwm-only, freshness={freshness_state}): {predicate.get('repository')} nonce #{nonce} verified offline",
                statement,
            )
        return (
            0,
            f"VALID [OS-SEALED-01] ({backend}+enterprise-cosigned, freshness={freshness_state}): {predicate.get('repository')} nonce #{nonce} verified offline",
            statement,
        )
    dual_tag = "+enterprise-cosigned" if enterprise_approval is not None else ""
    return (
        0,
        f"VALID [VENDOR-ONLY-NON-SEALED] ({backend}{dual_tag}, freshness={freshness_state}): {predicate.get('repository')} nonce #{nonce} verified offline",
        statement,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify Ouroboros Sentinel DSSE/in-toto v1 attestation offline.")
    parser.add_argument("--bundle", required=True, help="Path to local DSSE JSON envelope")
    parser.add_argument("--jwks", required=True, help="Path to local JWKS JSON file")
    parser.add_argument("--revocations", help="Path to local ES256-signed revocations.json (required by default)")
    parser.add_argument("--enterprise-key", help="Path to host-pinned Enterprise IAK JWK/JWKS JSON for dual-trust co-signing")
    parser.add_argument("--enterprise-approval", help="Path to Enterprise Deployment Approval DSSE JSON envelope")
    parser.add_argument("--revocation-state", help="Path to persistent revocation high-water mark JSON")
    parser.add_argument("--init-revocation-state", action="store_true", help="Explicitly initialize a new revocation HWM state file when absent")
    parser.add_argument("--monotonic-state-cmd", help="Optional external/TPM monotonic state command supporting 'read' and 'write'")
    parser.add_argument("--require-monotonic-witness", action="store_true", help="Fail closed (Exit 22) if --monotonic-state-cmd is omitted")
    parser.add_argument("--allow-unwitnessed-local-hwm", action="store_true", help="Non-regulated lab override: allow --sealed without --monotonic-state-cmd (downgrades verdict banner to OS-LOCAL-HWM-NON-SEALED)")
    parser.add_argument("--require-key-roles", action="store_true", help="Require explicit ouroboros_role JWK metadata on vendor and enterprise keys")
    parser.add_argument("--rules-manifest", help="Optional path to signed rules-manifest.json to bind passport rules_manifest_digest")
    parser.add_argument("--sealed", action="store_true", help="Enforce full OS-SEALED-01 policy (sealed-72h, sealed exit codes, dual-trust + HWM required)")
    parser.add_argument("--freshness-policy", choices=("legacy", "sealed-72h"), default="legacy")
    parser.add_argument("--allow-degraded", action="store_true", help="Allow 48-72h DEGRADED mode for low-risk enterprise approvals")
    parser.add_argument("--exit-profile", choices=("legacy", "sealed"), default="legacy")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit structured JSON verdict with security_code")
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
    parser.add_argument("--require-native-crypto", action="store_true", help="Require cryptography/OpenSSL backend")
    args = parser.parse_args(argv)

    def _emit(code: int, msg: str) -> int:
        if args.json_output:
            sealed = _LEGACY_TO_SEALED_CODE.get(code, code) if args.exit_profile == "legacy" else code
            print(json.dumps({"exit_code": code, "security_code": f"OS-EXIT-{sealed:02d}", "message": msg}))
        else:
            print(msg)
        return code

    if args.sealed:
        args.freshness_policy = "sealed-72h"
        args.exit_profile = "sealed"
        if not args.allow_unwitnessed_local_hwm:
            args.require_monotonic_witness = True
        if args.allow_missing_revocations or args.allow_failed_audit:
            return _emit(16, "SEALED_POLICY_VIOLATION: --sealed prohibits --allow-missing-revocations and --allow-failed-audit")
        if not (args.revocations and args.revocation_state and args.enterprise_key and args.enterprise_approval):
            return _emit(23, "SEALED_POLICY_VIOLATION: --sealed requires --revocations, --revocation-state, --enterprise-key, and --enterprise-approval")

    if not args.revocations and not args.allow_missing_revocations:
        code = 13 if args.exit_profile == "sealed" else 4
        return _emit(code, "REVOCATION_LIST_REQUIRED: pass --revocations <path> (or --allow-missing-revocations)")

    try:
        bundle = loads_strict(Path(args.bundle).read_text(encoding="utf-8"))
        jwks = loads_strict(Path(args.jwks).read_text(encoding="utf-8"))
        revocations = loads_strict(Path(args.revocations).read_text(encoding="utf-8")) if args.revocations else None
        ent_raw = loads_strict(Path(args.enterprise_key).read_text(encoding="utf-8")) if args.enterprise_key else None
        ent_jwks = ({"keys": [ent_raw]} if (isinstance(ent_raw, dict) and "keys" not in ent_raw) else ent_raw)
        ent_approval = loads_strict(Path(args.enterprise_approval).read_text(encoding="utf-8")) if args.enterprise_approval else None
        rules_manifest = loads_strict(Path(args.rules_manifest).read_text(encoding="utf-8")) if args.rules_manifest else None
    except Exception as exc:
        code = 10 if args.exit_profile == "sealed" else 2
        return _emit(code, f"SCHEMA_OR_SERIALIZATION_INVALID: {exc}")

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
        require_native_crypto=args.require_native_crypto,
        enterprise_jwks=ent_jwks,
        enterprise_approval=ent_approval,
        revocation_state_path=Path(args.revocation_state) if args.revocation_state else None,
        freshness_policy=args.freshness_policy,
        allow_degraded=args.allow_degraded,
        exit_profile=args.exit_profile,
        init_revocation_state=args.init_revocation_state,
        rules_manifest=rules_manifest,
        monotonic_state_cmd=shlex.split(args.monotonic_state_cmd) if args.monotonic_state_cmd else None,
        require_monotonic_witness=args.require_monotonic_witness,
        require_key_roles=args.require_key_roles,
    )
    return _emit(code, msg)


if __name__ == "__main__":
    sys.exit(main())
