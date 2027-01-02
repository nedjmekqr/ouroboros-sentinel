# OS-SEALED-01 Rev. 1.6 — Sealed Enterprise Engineering Specification

**Document ID:** `OS-SEALED-01`  
**Revision:** `1.4` (2 January 2027)  
**Target Implementations:** Ouroboros Sentinel Edge Oracle `v9.10.2+` & Public Client `v3.12.7+`  
**License:** MIT (Client / Offline Verifier / Runtime Proxy / Profiles)

---

## 1. Mandatory Security Invariants (`INV-01` .. `INV-10`)

| ID | Invariant | Enforcement Mechanism | Primary Code / Endpoint |
| :--- | :--- | :--- | :--- |
| **INV-01** | **Dual-Trust Authority Separation** | Centralized inside `verify_bundle(exit_profile="sealed")`: vendor ES256 Trust Passport is insufficient across every CLI/API entry point (`verify`, `export-github-allowlist`, `airgap-bundle verify`, `sentinel-proxy --sealed`); requires Enterprise IAK DSSE approval (`enterprise-approval/v1`) with strict canonical 43-char base64url zero-pad-bit `(qx, qy)` + duplicate-`kid` rejection + two-tier key-role separation (disjoint `--jwks` vs `--enterprise-key` stores by default, plus optional `--require-key-roles` enforcing explicit `ouroboros_role` JWK metadata). | `verifier.py`, `airgap.py`, `cli.py` |
| **INV-02** | **Immutable Vendor Assessment Evidence** | Enterprise approval binds both the vendor DSSE PAE SHA-256 (`subject[0].digest.sha256`) and vendor signature SHA-256 (`vendor_signature_sha256`), plus `repository`, `vendor_nonce`, and mandatory non-negative integer `minimum_revocation_sequence`. | `airgap.py`, `verifier.py` |
| **INV-03** | **Source-to-Executable Typed Binding** | `--sealed` requires `--pin-target` across **both** `stdio` and Streamable HTTP/UDS proxy modes, rejects synthetic/placeholder OCI digests, enforces `docker/podman image inspect` in `stdio` OCI mode, and enforces kernel `SO_PEERCRED` (`--expected-peer-uid`) + `/proc/<pid>` / `--backend-runtime-evidence` binding on `unix://` UDS upstreams. | `proxy.py`, `worker.py` |
| **INV-04** | **Implementation Integrity Beyond Manifests** | Single-pass POSIX `os.fwalk`/`dir_fd`/`O_NOFOLLOW` read+hash+stage (`stage_and_verify_directory_tree`), strict rejection of absolute/drive/UNC symlinks (`Exit 14`), post-staging symlink containment verification, parent-directory `fsync`, `0700` private read-only (`0500`/`0400`) staging (or `/proc/self/fd/<fd>`), `mcp-lock.json` v2 downgrade blocking, and persistent quarantine (`--quarantine-state`). | `proxy.py`, `deploy/` |
| **INV-05** | **Monotonic Revocation Sequence** | `ouroboros.revocations.v2` carries `sequence`, `previous_snapshot_digest`, `snapshot_digest`, `snapshot_signature_b64u`, `minimum_client_version`, and `valid_until`. `--sealed` enforces exclusive locked HWM + audit log, rejects missing HWM (`Exit 22`), verifies both witness `revocation_sequence` and `snapshot_digest` (`Exit 15`), and executes WAL + read-after-write witness reconciliation (`--monotonic-state-cmd`, mandatory under `--require-monotonic-witness`) with fail-closed `.recovery_required.json` on ambiguous outcomes. | `verifier.py`, `/.well-known/revocations.json` |
| **INV-06** | **Monotonic Deployment Promotion** | `verify-promotion` requires `--state-out` (`Exit 22`), enforces all 6 monotonic witness fields (`promotion_sequence`, `release_sequence`, `approval_sequence`, `minimum_permitted_release_sequence`, `last_revocation_sequence`, `used_break_glass_ids`), rejects local rollback behind witness (`Exit 15`), and enforces enterprise-signed `promotion-state/v1` monotonic sequences. | `airgap.py`, `cli.py` |
| **INV-07** | **Explicit Freshness & Degraded Policy** | Standard Profile: 30-day passport TTL (`VALID [VENDOR-ONLY-NON-SEALED]`). Sealed Profile (`--sealed` / `sealed-72h`): 72h revocation TTL (`0-24h NORMAL`, `24-48h WARNING`, `48-72h DEGRADED` requiring `--allow-degraded` + `risk_class=low`, `>72h EXPIRED`), plus `boot_id` + `time.monotonic()` clock-freeze detection (`Exit 19`). | `verifier.py`, `docs/verify_offline.py` |
| **INV-08** | **Zero Proxy Bypass & Zero Fail-Open** | Strict JSON (`loads_strict`, duplicate-key + non-finite rejection) drops unparsed frames in both directions (`Exit 10`, JSON-RPC `-32700`), blocks HTTP `3xx` redirects & `Transfer-Encoding`, and enforces `AF_UNIX` UDS + `network_mode: none` / `PrivateNetwork=yes` / `NetworkPolicy` + strict seccomp parity. | `proxy.py`, `deploy/` |
| **INV-09** | **A/B Slot Preservation on Failed Upgrade** | Slot promotion requires `--slots-dir`, `--active-link`, and `--healthcheck-cmd` (`--state-only` prohibited under `--sealed`), executing a crash-durable 3-phase WAL commit (`active_link` switch -> `state_out` durable write -> `monotonic_state_cmd` witness write -> read-after-write witness reconciliation + parent-directory `fsync`). Commit-then-error reconciles forward; confirmed non-commit rolls back `state_out` and `active_link` (`Exit 22`); ambiguous/unreadable witness enters fail-closed `OS_WITNESS_RECOVERY_REQUIRED` (`.recovery_required.json`). | `airgap.py` |
| **INV-10** | **Bounded Break-Glass Recovery** | Release downgrade requires `break-glass/v1` DSSE with `>= 2` distinct enterprise `keyid` signatures, unique `authorization_id` (anti-replay), `not_after`, and exact `target_promotion_sequence` + `target_release_sequence`. | `airgap.py` |

---

## 2. Canonical `ouroboros-tree-v1` Digest Specification

Used identically by `worker.py` (Edge tarball scanner) and `proxy.py` (`compute_tree_digest`):
1. Walk directory tree with `followlinks=False`, ignoring `.git`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `.DS_Store`, `*.pyc`, `*.pyo`. (In `--sealed` mode, `.git` must contain only inert git metadata and zero symlinks/scripts; pre-existing `__pycache__`/`.pyc` are rejected.)
2. For each regular file: record `f"{rel}\x00F\x000000\x00{size_bytes}\x00{sha256_hex}"` where `rel` is NFC-normalized POSIX relative path.
3. For each in-tree symlink (file or directory, target must resolve inside tree and outside ignored dirs): record `f"{rel}\x00L\x000000\x00{len(link_tgt_utf8)}\x00{sha256_hex(link_tgt)}"`.
4. Sort records lexicographically and hash `"ouroboros-tree-v1\x00" + "\n".join(records)` with SHA-256.

---

## 3. Sealed Exit Codes (`--exit-profile sealed` / `--sealed`)

| Code | Constant | Meaning |
| :--- | :--- | :--- |
| `0` | `VALID` | All cryptographic, HWM, freshness, implementation, and policy checks passed. |
| `10` | `SCHEMA_OR_SERIALIZATION_INVALID` | Malformed JSON, duplicate key, `NaN`/`Infinity`, invalid RPC `id`, or wrong `predicateType`. |
| `11` | `SIGNATURE_INVALID` | ES256 / DSSE / `rules-manifest` / `revocations` signature verification failed. |
| `12` | `UNKNOWN_OR_OVERLAPPING_KEY` | Unknown `kid`, duplicate `kid`, or vendor/enterprise key coordinate overlap (`INV-01`). |
| `13` | `REVOKED_OR_EXPIRED_OR_STALE` | Revoked nonce or `kid`, expired passport/approval, or >72h stale revocation snapshot. |
| `14` | `ARTIFACT_OR_DIGEST_MISMATCH` | `ouroboros-tree-v1`, commit, `rules_manifest_digest`, or air-gap artifact digest mismatch. |
| `15` | `ANTI_ROLLBACK_VIOLATION` | Revocation/promotion sequence rollback, equivocation, broken chain, or v1 downgrade. |
| `16` | `POLICY_OR_AUDIT_FAILED` | `audit_passed != true`, disallowed `--sealed` flag, floating runner, or `--lock` inside target tree. |
| `17` | `RUNTIME_FIREWALL_BLOCKED` | Unpinned tool, blocked tool, or prompt-injection in tool/response payload. |
| `18` | `DLP_OR_TRANSPORT_VIOLATION` | Secret/credential exfiltration attempt or unsupported `unix://` on non-POSIX. |
| `19` | `CLOCK_ROLLBACK_DETECTED` | Wall-clock rollback or clock-freeze detected via HWM `boot_id` + `time.monotonic()`. |
| `20` | `INCOMPLETE_PROVENANCE` | Air-gap bundle missing required `passport.dsse.json` or `revocations.json`. |
| `22` | `STATE_OR_CRYPTO_BACKEND_FAILURE` | Missing HWM state without `--init-revocation-state`, corrupt state, or missing native crypto. |
| `23` | `ENTERPRISE_APPROVAL_INVALID` | Missing dual-trust `--enterprise-key` / `--enterprise-approval` or insufficient approvers. |
| `24` | `ARCHIVE_SAFETY_VIOLATION` | Symlink, traversal, case collision, tarbomb, or unlisted file in `.osb.tar.gz`. |
| `25` | `RECOVERY_AUTH_INVALID` | Invalid, single-key, expired, or replayed `break-glass/v1` recovery authorization. |

---

## 4. Acceptance Test Matrix (`AT-01` .. `AT-20`)

- `AT-01`..`AT-10` (`tests/adversarial/test_ciso_at01_at10.py`): Dual-trust key separation, HWM rollback/equivocation, clock rollback, 72h freshness transitions, batch RPC & SSE DLP, archive traversal, `SAFE_ENV`, Scenario-2 tree tamper, and A/B promotion + break-glass.
- `AT-11`..`AT-20` (`tests/adversarial/test_reaudit_p0_p1.py`): Duplicate-key stdio/HTTP/SSE fail-closed (`Exit 10`), float/bool/duplicate-batch IDs, HTTP `chunked`/`3xx` block, JWK `=` padding overlap (`Exit 12`), v2->v1 revocation downgrade (`Exit 15`), deleted HWM (`Exit 22`), frozen wall-clock (`Exit 19`), `.git`/dir-symlink bypass (`Exit 14`), wrapper/eval runner ban (`Exit 16`), typed `ouroboros_tree_v1` binding (`Exit 0`/`14`), unbound air-gap artifact (`Exit 14`), unsigned promotion/single-key break-glass (`Exit 11`/`25`), and `export-github-allowlist`.
