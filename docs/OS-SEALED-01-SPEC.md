# OS-SEALED-01 Rev. 1.3 — Sealed Enterprise Engineering Specification

**Document ID:** `OS-SEALED-01`  
**Revision:** `1.3` (2 January 2027)  
**Target Implementations:** Ouroboros Sentinel Edge Oracle `v9.10.2+` & Public Client `v3.12.4+`  
**License:** MIT (Client / Offline Verifier / Runtime Proxy / Profiles)

---

## 1. Mandatory Security Invariants (`INV-01` .. `INV-10`)

| ID | Invariant | Enforcement Mechanism | Primary Code / Endpoint |
| :--- | :--- | :--- | :--- |
| **INV-01** | **Dual-Trust Authority Separation** | Centralized inside `verify_bundle(exit_profile="sealed")`: vendor ES256 Trust Passport is insufficient across every CLI/API entry point (`verify`, `export-github-allowlist`, `airgap-bundle verify`, `sentinel-proxy --sealed`); requires Enterprise IAK DSSE approval (`enterprise-approval/v1`) with strict canonical 43-char base64url zero-pad-bit `(qx, qy)` + duplicate-`kid` rejection + two-tier key-role separation (disjoint `--jwks` vs `--enterprise-key` stores by default, plus optional `--require-key-roles` enforcing explicit `ouroboros_role` JWK metadata). | `verifier.py`, `airgap.py`, `cli.py` |
| **INV-02** | **Immutable Vendor Assessment Evidence** | Enterprise approval binds both the vendor DSSE PAE SHA-256 (`subject[0].digest.sha256`) and vendor signature SHA-256 (`vendor_signature_sha256`), plus `repository`, `vendor_nonce`, and mandatory non-negative integer `minimum_revocation_sequence`. | `airgap.py`, `verifier.py` |
| **INV-03** | **Source-to-Executable Typed Binding** | `--sealed` requires `--pin-target` across **both** `stdio` and Streamable HTTP/UDS proxy modes and requires non-empty passport `subject`s matching `ouroboros_tree_v1`, `ouroboros_pydist_v1`, `executable_sha256`, or `oci_digest`. | `proxy.py`, `worker.py` |
| **INV-04** | **Implementation Integrity Beyond Manifests** | True single-pass `O_NOFOLLOW` read+hash+stage (`stage_and_verify_directory_tree`) into `0700` private read-only (`0500`/`0400`) staging (or Linux `/proc/self/fd/<fd>` on `ST_NOEXEC`), POSIX `O_NOFOLLOW` + `0o022` hygiene, `mcp-lock.json` v2 downgrade blocking, cross-restart persistent quarantine (`--quarantine-state`), and read-only OS/OCI mounts. | `proxy.py`, `deploy/` |
| **INV-05** | **Monotonic Revocation Sequence** | `ouroboros.revocations.v2` carries `sequence`, `previous_snapshot_digest`, `snapshot_digest`, `snapshot_signature_b64u`, `minimum_client_version`, and `valid_until`. `--sealed` enforces exclusive locked HWM + audit log, rejects missing HWM (`Exit 22`), rejects `init_state` overwrite (`Exit 15`), requires `chain_proof` or signed enterprise checkpoint on sequence jumps >1, and supports `--monotonic-state-cmd` TPM/HSM witness hooks (mandatory under `--require-monotonic-witness`) with transactional local HWM rollback if the witness write fails. | `verifier.py`, `/.well-known/revocations.json` |
| **INV-06** | **Monotonic Deployment Promotion** | `verify-promotion` requires `--state-out` (`Exit 22`), cross-checks `--current` against existing disk anchor (`Exit 15`), supports `--monotonic-state-cmd` witness hooks (mandatory under `--require-monotonic-witness`), and enforces enterprise-signed `promotion-state/v1` monotonic sequences. | `airgap.py`, `cli.py` |
| **INV-07** | **Explicit Freshness & Degraded Policy** | Standard Profile: 30-day passport TTL (`VALID [VENDOR-ONLY-NON-SEALED]`). Sealed Profile (`--sealed` / `sealed-72h`): 72h revocation TTL (`0-24h NORMAL`, `24-48h WARNING`, `48-72h DEGRADED` requiring `--allow-degraded` + `risk_class=low`, `>72h EXPIRED`), plus `boot_id` + `time.monotonic()` clock-freeze detection (`Exit 19`). | `verifier.py`, `docs/verify_offline.py` |
| **INV-08** | **Zero Proxy Bypass & Zero Fail-Open** | Strict JSON (`loads_strict`, duplicate-key + non-finite rejection) drops unparsed frames in both directions (`Exit 10`, JSON-RPC `-32700`), blocks HTTP `3xx` redirects & `Transfer-Encoding`, and enforces `AF_UNIX` UDS + `network_mode: none` / `PrivateNetwork=yes` / `NetworkPolicy` + strict seccomp parity. | `proxy.py`, `deploy/` |
| **INV-09** | **A/B Slot Preservation on Failed Upgrade** | Promotion transition validates target `--slots-dir`, `--healthcheck-cmd`, and non-symlink safety before executing a 3-phase transactional commit (`--active-link` switch -> `--state-out` durable write -> `--monotonic-state-cmd` witness write last). If `--state-out` write fails, `--active-link` is restored (or unlinked on first install); if `--monotonic-state-cmd` write fails, **both** `--state-out` and `--active-link` are rolled back atomically (`Exit 22`) so the external witness is never advanced past local state. *(Regulated deployments should pass `--require-monotonic-witness` to bind a hardware TPM/HSM witness.)* | `airgap.py` |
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
