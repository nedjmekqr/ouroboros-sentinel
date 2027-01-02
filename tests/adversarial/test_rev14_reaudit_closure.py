"""OS-SEALED-01 Rev 1.4 (v3.12.5) Adversarial Re-Audit Closure Suite."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "docs"))

from ouroboros_sentinel import airgap, cli, proxy, verifier  # noqa: E402
import verify_offline  # noqa: E402


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _gen_p256(kid: str, *, role: str | None = None):
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key().public_numbers()
    jwk: dict = {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": kid,
        "x": _b64u(pub.x.to_bytes(32, "big")),
        "y": _b64u(pub.y.to_bytes(32, "big")),
    }
    if role:
        jwk["ouroboros_role"] = role
    priv_jwk = dict(jwk, d=_b64u(priv.private_numbers().private_value.to_bytes(32, "big")))
    return priv, jwk, priv_jwk


def _sign_raw(priv, msg: bytes) -> bytes:
    r, s = decode_dss_signature(priv.sign(msg, ec.ECDSA(hashes.SHA256())))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _dsse(priv, kid: str, stmt: dict, *, payload_type: str = "application/vnd.in-toto+json") -> dict:
    pb = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pae = verifier.dsse_pae(payload_type, pb)
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(pb).decode("ascii"),
        "signatures": [{"keyid": kid, "sig": base64.b64encode(_sign_raw(priv, pae)).decode("ascii")}],
    }


def _make_rev(priv, kid: str, seq: int, gen_at: int, *, prev_digest: str | None = None) -> dict:
    sha = "0x" + hashlib.sha256(b"[]").hexdigest()
    core = {
        "schema": "ouroboros.revocations.v2",
        "sequence": seq,
        "previous_snapshot_digest": prev_digest,
        "generated_at": gen_at,
        "valid_until": gen_at + 72 * 3600,
        "minimum_client_version": "3.12.0",
        "revoked_kids": [],
        "revocation_count": 0,
        "revocations_sha256": sha,
    }
    snap_d = verifier.compute_revocation_snapshot_digest(core)
    prev_s = prev_digest if prev_digest is not None else "genesis"
    return {
        **core,
        "entries": [],
        "signing_alg": "ES256",
        "signing_kid": kid,
        "signature_b64u": _b64u(_sign_raw(priv, f"revocations:{gen_at}:{sha}".encode("utf-8"))),
        "snapshot_digest": snap_d,
        "snapshot_signature_b64u": _b64u(_sign_raw(priv, f"revocations.v2:{seq}:{prev_s}:{gen_at}:3.12.0:{snap_d}".encode("utf-8"))),
    }


def _can_symlink() -> bool:
    if os.name != "nt":
        return True
    try:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            (p / "t.txt").write_text("x", encoding="utf-8")
            (p / "l.txt").symlink_to(p / "t.txt")
            return True
    except OSError:
        return False


class TestRev14ReauditClosure(unittest.TestCase):
    def setUp(self) -> None:
        self.now = int(time.time())
        self.v_priv, self.v_jwk, _ = _gen_p256("vendor-v1", role="vendor_attestation")
        self.e_priv, self.e_jwk, self.e_priv_jwk = _gen_p256("ent-v1", role="enterprise_approval")
        self.v_jwks = {"keys": [self.v_jwk]}
        self.e_jwks = {"keys": [self.e_jwk]}
        self.rev1 = _make_rev(self.v_priv, "vendor-v1", 1, self.now - 30)
        self.rev2 = _make_rev(self.v_priv, "vendor-v1", 2, self.now - 10, prev_digest=self.rev1["snapshot_digest"])

        rules_list = [{"id": "ORS-01", "cwe": "CWE-78"}]
        rm_dig = "0x" + hashlib.sha256(json.dumps(rules_list, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
        self.rules_dsse = _dsse(
            self.v_priv,
            "vendor-v1",
            {
                "schema": "ouroboros.rules-manifest.v1",
                "schema_version": "1.0",
                "rule_count": 1,
                "rules": rules_list,
                "rules_manifest_digest": rm_dig,
            },
            payload_type="application/vnd.ouroboros.rules-manifest+json",
        )
        self.passport = _dsse(
            self.v_priv,
            "vendor-v1",
            {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "acme/mcp", "digest": {"sha256": "a" * 64, "gitCommit": "b" * 40}}],
                "predicateType": "https://ouroboros-sentinel.dev/schemas/mcp-trust/v1",
                "predicate": {
                    "repository": "acme/mcp",
                    "nonce": 200,
                    "issued_at": self.now - 60,
                    "expires_at": self.now + 3600,
                    "audit_passed": True,
                    "rules_manifest_digest": rm_dig,
                },
            },
        )
        self.approval = airgap.create_enterprise_approval(
            self.passport,
            self.e_priv_jwk,
            approvers=["ciso@acme.corp", "secops@acme.corp"],
            risk_class="low",
            minimum_revocation_sequence=1,
            now=self.now,
        )

    @unittest.skipUnless(_can_symlink(), "OS symlink privilege required")
    def test_p1_inv04_absolute_symlink_rejected_and_relative_isolated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            src_abs = root / "src_abs"
            src_abs.mkdir()
            (src_abs / "real.py").write_text("VERSION = 1\n", encoding="utf-8")
            (src_abs / "abs_link.py").symlink_to(str((src_abs / "real.py").resolve()))

            with self.assertRaises(proxy.LockfileIntegrityError) as ctx_d:
                proxy.compute_tree_digest(src_abs, reject_pyc=True)
            self.assertEqual(ctx_d.exception.sealed_code, 14)

            with self.assertRaises(proxy.LockfileIntegrityError) as ctx_s:
                proxy.stage_and_verify_directory_tree(src_abs, root / "staged_abs", "sha256:" + "0" * 64)
            self.assertEqual(ctx_s.exception.sealed_code, 14)

            # Relative symlink stays strictly inside staged_root and resists post-staging source mutation
            src_rel = root / "src_rel"
            src_rel.mkdir()
            (src_rel / "real.py").write_text("VERSION = 1\n", encoding="utf-8")
            (src_rel / "rel_link.py").symlink_to("real.py")
            dig = proxy.compute_tree_digest(src_rel, reject_pyc=True)
            staged_rel = root / "staged_rel"
            proxy.stage_and_verify_directory_tree(src_rel, staged_rel, dig)
            (src_rel / "real.py").write_text("VERSION = 2\n", encoding="utf-8")
            self.assertEqual((staged_rel / "rel_link.py").resolve().parent, staged_rel.resolve())
            self.assertEqual((staged_rel / "rel_link.py").read_text(encoding="utf-8"), "VERSION = 1\n")
            proxy._make_tree_writable_for_cleanup(staged_rel)

    def test_p1_ambiguous_witness_commit_then_error_reconciles_forward(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            hwm = p / "hwm.json"
            wf = p / "hwm_witness.json"
            w_py = p / "commit_then_err.py"
            w_py.write_text(
                "import sys\nfrom pathlib import Path\n"
                f"wf = Path(r'{wf}')\n"
                "if sys.argv[1] == 'read':\n"
                "    print(wf.read_text() if wf.exists() else '{\"revocation_sequence\":0}')\n"
                "else:\n"
                "    wf.write_text(sys.stdin.read())\n"
                "    sys.exit(1)\n",
                encoding="utf-8",
            )
            rc, msg, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=time.time(),
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=hwm, init_revocation_state=True,
                monotonic_state_cmd=[sys.executable, str(w_py)],
                exit_profile="sealed", require_key_roles=True,
            )
            self.assertEqual(rc, 0, msg)
            self.assertTrue(hwm.exists())
            self.assertFalse(Path(f"{hwm}.txn.json").exists())

            # Same commit-then-error reconciliation for promotion state
            prom_state = p / "prom.dsse.json"
            pwf = p / "prom_witness.json"
            pw_py = p / "prom_commit_err.py"
            pw_py.write_text(
                "import sys\nfrom pathlib import Path\n"
                f"wf = Path(r'{pwf}')\n"
                "if sys.argv[1] == 'read':\n"
                "    print(wf.read_text() if wf.exists() else '{\"promotion_sequence\":0}')\n"
                "else:\n"
                "    wf.write_text(sys.stdin.read())\n"
                "    sys.exit(1)\n",
                encoding="utf-8",
            )
            cand = _dsse(self.e_priv, "ent-v1", {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "slot:A", "digest": {"sha256": "a" * 64}}],
                "predicateType": "https://ouroboros-sentinel.dev/schemas/promotion-state/v1",
                "predicate": {
                    "promotion_sequence": 1, "release_sequence": 1, "approval_sequence": 1,
                    "active_slot": "A", "active_version": "1.0.0",
                    "minimum_permitted_release_sequence": 1, "last_revocation_sequence": 1,
                },
            })
            rc_p, msg_p = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=cand,
                state_out_path=prom_state, init_promotion=True, now=self.now,
                monotonic_state_cmd=[sys.executable, str(pw_py)], state_only=True,
            )
            self.assertEqual(rc_p, 0, msg_p)
            self.assertTrue(prom_state.exists())
            self.assertIn("PROMOTION_STATE_ONLY_VERIFIED", msg_p)

    def test_p1_ambiguous_witness_total_read_failure_enters_recovery_required_and_auto_recovers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            hwm = p / "hwm.json"
            wf = p / "hwm_w.json"
            w_bad = p / "bad_w.py"
            w_bad.write_text(
                "import sys\nfrom pathlib import Path\n"
                f"wf = Path(r'{wf}')\n"
                "if sys.argv[1] == 'read':\n"
                "    if wf.exists() and wf.read_text().strip() != '{\"revocation_sequence\":0}':\n"
                "        sys.exit(1)\n"
                "    print('{\"revocation_sequence\":0}')\n"
                "else:\n"
                "    wf.write_text(sys.stdin.read())\n"
                "    sys.exit(1)\n",
                encoding="utf-8",
            )
            rc, msg, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=time.time(),
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=hwm, init_revocation_state=True,
                monotonic_state_cmd=[sys.executable, str(w_bad)],
                exit_profile="sealed",
            )
            self.assertEqual(rc, 22, msg)
            self.assertIn("OS_WITNESS_RECOVERY_REQUIRED", msg)
            self.assertTrue(Path(f"{hwm}.recovery_required.json").exists())

            # Next invocation with healthy witness reconciles forward automatically
            w_good = p / "good_w.py"
            w_good.write_text(
                "import sys\nfrom pathlib import Path\n"
                f"wf = Path(r'{wf}')\n"
                "if sys.argv[1] == 'read':\n"
                "    print(wf.read_text() if wf.exists() else '{\"revocation_sequence\":0}')\n"
                "else:\n"
                "    wf.write_text(sys.stdin.read())\n",
                encoding="utf-8",
            )
            rc2, msg2, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=time.time(),
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=hwm, init_revocation_state=False,
                monotonic_state_cmd=[sys.executable, str(w_good)],
                exit_profile="sealed",
            )
            self.assertEqual(rc2, 0, msg2)
            self.assertFalse(Path(f"{hwm}.recovery_required.json").exists())

    def test_p1_inv06_all_promotion_witness_fields_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            state_out = p / "prom.dsse.json"
            cur_s4 = _dsse(self.e_priv, "ent-v1", {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "slot:A", "digest": {"sha256": "a" * 64}}],
                "predicateType": "https://ouroboros-sentinel.dev/schemas/promotion-state/v1",
                "predicate": {
                    "promotion_sequence": 4, "release_sequence": 4, "approval_sequence": 4,
                    "active_slot": "A", "active_version": "1.0.4",
                    "minimum_permitted_release_sequence": 4, "last_revocation_sequence": 1,
                },
            })
            state_out.write_text(json.dumps(cur_s4), encoding="utf-8")
            cand_s6 = _dsse(self.e_priv, "ent-v1", {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "slot:B", "digest": {"sha256": "b" * 64}}],
                "predicateType": "https://ouroboros-sentinel.dev/schemas/promotion-state/v1",
                "predicate": {
                    "promotion_sequence": 6, "release_sequence": 6, "approval_sequence": 6,
                    "active_slot": "B", "active_version": "1.0.6",
                    "minimum_permitted_release_sequence": 6, "last_revocation_sequence": 1,
                },
            })
            w_py = p / "w5.py"
            w_py.write_text(
                "import json, sys\n"
                "print(json.dumps({'promotion_sequence': 5, 'release_sequence': 10, 'approval_sequence': 5, "
                "'minimum_permitted_release_sequence': 10, 'last_revocation_sequence': 1, 'used_break_glass_ids': []}))\n",
                encoding="utf-8",
            )
            rc, msg = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=cand_s6,
                current_envelope=cur_s4, state_out_path=state_out, now=self.now,
                monotonic_state_cmd=[sys.executable, str(w_py)], state_only=True,
            )
            self.assertEqual(rc, 15, msg)

    def test_p1_inv05_revocation_witness_digest_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            hwm = p / "hwm.json"
            w_py = p / "w_bad_dig.py"
            w_py.write_text(
                "import json, sys\n"
                "if sys.argv[1] == 'read':\n"
                "    print(json.dumps({'revocation_sequence': 1, 'snapshot_digest': '0x' + 'f' * 64}))\n",
                encoding="utf-8",
            )
            rc, msg, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=time.time(),
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=hwm, init_revocation_state=True,
                monotonic_state_cmd=[sys.executable, str(w_py)], exit_profile="sealed",
            )
            self.assertEqual(rc, 15, msg)

    def test_p1_inv03_placeholder_digest_and_uds_peercred_binding(self) -> None:
        with self.assertRaises(proxy.LockfileIntegrityError) as ctx_ph:
            proxy.measure_target(
                "oci_image:ghcr.io/nedjmekqr/ouroboros-sentinel@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                sealed=True,
            )
        self.assertEqual(ctx_ph.exception.sealed_code, 14)

        if hasattr(socket, "AF_UNIX") and os.name != "nt":
            with tempfile.TemporaryDirectory() as td:
                sock_p = Path(td) / "srv.sock"
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv.bind(str(sock_p))
                srv.listen(1)
                done = threading.Event()

                def _accept_once() -> None:
                    c, _ = srv.accept()
                    done.wait(timeout=2)
                    c.close()

                t = threading.Thread(target=_accept_once, daemon=True)
                t.start()
                cli_s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                cli_s.connect(str(sock_p))
                try:
                    import re as _re
                    from unittest import mock as _mock
                    ev_p = Path(td) / "ev.dsse.json"
                    real_dig = "sha256:" + "1234567890abcdef" * 4
                    cid_val = "abcdef0123456789" * 2
                    proc_sample = ""
                    for pp in (Path(f"/proc/{os.getpid()}/cgroup"), Path(f"/proc/{os.getpid()}/mountinfo")):
                        if pp.is_file():
                            proc_sample += pp.read_text(encoding="utf-8", errors="ignore")
                    m_cid = _re.search(r"[0-9a-f]{12,64}", proc_sample.lower())
                    if m_cid and len(set(m_cid.group(0))) > 1:
                        cid_val = m_cid.group(0)
                    ev_dsse = airgap.create_runtime_evidence_attestation(
                        self.e_priv_jwk,
                        oci_digest=real_dig,
                        peer_uid=os.geteuid(),
                        container_id=cid_val,
                    )
                    ev_p.write_text(json.dumps(ev_dsse), encoding="utf-8")
                    os.chmod(ev_p, 0o600)
                    ctx_mgr = (
                        _mock.patch.object(Path, "read_text", return_value=f"0::/docker/{cid_val}\n")
                        if not m_cid else
                        _mock.patch.object(Path, "exists", wraps=Path.exists)
                    )
                    if not m_cid:
                        # Inject matching cgroup/mountinfo line only if host has no 12-hex container ID
                        orig_rt = Path.read_text

                        def _rt(self_p: Path, *a, **kw):
                            if self_p.parts[:2] == ("/", "proc") and self_p.name in ("cgroup", "mountinfo"):
                                return f"0::/docker/{cid_val}\n"
                            return orig_rt(self_p, *a, **kw)

                        ctx_mgr = _mock.patch.object(Path, "read_text", _rt)
                    with ctx_mgr:
                        proxy.verify_uds_peer_identity(
                            cli_s,
                            expected_peer_uid=os.geteuid(),
                            measured_impl={"mode": "oci_image", "oci_digest": real_dig},
                            backend_runtime_evidence=str(ev_p),
                            enterprise_jwks=self.e_jwks,
                            require_key_roles=True,
                            sealed=True,
                        )
                    with self.assertRaises(proxy.LockfileIntegrityError) as ctx_uid:
                        proxy.verify_uds_peer_identity(
                            cli_s,
                            expected_peer_uid=os.geteuid() + 1,
                            measured_impl={"mode": "oci_image", "oci_digest": real_dig},
                            backend_runtime_evidence=str(ev_p),
                            enterprise_jwks=self.e_jwks,
                            require_key_roles=True,
                            sealed=True,
                        )
                    self.assertEqual(ctx_uid.exception.sealed_code, 14)
                finally:
                    done.set()
                    cli_s.close()
                    srv.close()
                    t.join(timeout=3)

    def test_p2_slot_promotion_requires_healthcheck_and_slots_vs_state_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            slots = p / "slots"
            (slots / "A").mkdir(parents=True)
            cand = _dsse(self.e_priv, "ent-v1", {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "slot:A", "digest": {"sha256": "a" * 64}}],
                "predicateType": "https://ouroboros-sentinel.dev/schemas/promotion-state/v1",
                "predicate": {
                    "promotion_sequence": 1, "release_sequence": 1, "approval_sequence": 1,
                    "active_slot": "A", "active_version": "1.0.0",
                    "minimum_permitted_release_sequence": 1, "last_revocation_sequence": 1,
                },
            })
            rc_nh, msg_nh = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=cand,
                state_out_path=p / "st.dsse.json", init_promotion=True, now=self.now,
                slots_dir=slots, active_link=p / "active",
            )
            self.assertEqual(rc_nh, 16, msg_nh)

            rc_ss, _ = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=cand,
                state_out_path=p / "st2.dsse.json", init_promotion=True, now=self.now,
                state_only=True, sealed=True,
            )
            self.assertEqual(rc_ss, 16)

            cand_f = p / "cand.dsse.json"; cand_f.write_text(json.dumps(cand), encoding="utf-8")
            ek_f = p / "ek.json"; ek_f.write_text(json.dumps(self.e_jwks), encoding="utf-8")
            rc_cli_fail = cli.main(["verify-promotion", "--candidate", str(cand_f), "--enterprise-key", str(ek_f), "--state-out", str(p / "st3.dsse.json"), "--init-promotion"])
            self.assertEqual(rc_cli_fail, 16)

    def test_p2_offline_dsse_rules_manifest_integration(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            rc, msg, _ = verify_offline.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=time.time(),
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=p / "hwm.json", init_revocation_state=True,
                rules_manifest=self.rules_dsse, exit_profile="sealed", require_key_roles=True,
            )
            self.assertEqual(rc, 0, msg)

            bad_rules = _dsse(
                self.v_priv,
                "vendor-v1",
                {
                    "schema": "ouroboros.rules-manifest.v1",
                    "rule_count": 1,
                    "rules": [{"id": "TAMPERED"}],
                    "rules_manifest_digest": "0x" + "0" * 64,
                },
                payload_type="application/vnd.ouroboros.rules-manifest+json",
            )
            rc_bad, _, _ = verify_offline.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=time.time(),
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=p / "hwm2.json", init_revocation_state=True,
                rules_manifest=bad_rules, exit_profile="sealed", require_key_roles=True,
            )
            self.assertEqual(rc_bad, 14)


if __name__ == "__main__":
    unittest.main()
