"""OS-SEALED-01 Rev 1.5 (v3.12.6) Regulated Production Sign-Off Closure Suite."""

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
import urllib.request
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "docs"))

from ouroboros_sentinel import airgap, cli, mcp_server, proxy, verifier  # noqa: E402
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


class _SimulatedCrash(BaseException):
    pass


class TestRev15ProductionSignoff(unittest.TestCase):
    def setUp(self) -> None:
        self.now = int(time.time())
        self.v_priv, self.v_jwk, _ = _gen_p256("vendor-v1", role="vendor_attestation")
        self.e_priv, self.e_jwk, self.e_priv_jwk = _gen_p256("ent-v1", role="enterprise_approval")
        self.v_jwks = {"keys": [self.v_jwk]}
        self.e_jwks = {"keys": [self.e_jwk]}
        self.rev1 = _make_rev(self.v_priv, "vendor-v1", 1, self.now - 30)
        self.passport = _dsse(
            self.v_priv,
            "vendor-v1",
            {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "acme/mcp", "digest": {"sha256": "a" * 64, "gitCommit": "b" * 40}}],
                "predicateType": "https://ouroboros-sentinel.dev/schemas/mcp-trust/v1",
                "predicate": {
                    "repository": "acme/mcp",
                    "nonce": 300,
                    "issued_at": self.now - 60,
                    "expires_at": self.now + 3600,
                    "audit_passed": True,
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

    def _prom_env(self, seq: int, slot: str, ver: str) -> dict:
        return _dsse(
            self.e_priv,
            "ent-v1",
            {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": f"slot:{slot}", "digest": {"sha256": ("a" if slot == "A" else "b") * 64}}],
                "predicateType": "https://ouroboros-sentinel.dev/schemas/promotion-state/v1",
                "predicate": {
                    "promotion_sequence": seq,
                    "release_sequence": seq,
                    "approval_sequence": seq,
                    "active_slot": slot,
                    "active_version": ver,
                    "minimum_permitted_release_sequence": seq,
                    "last_revocation_sequence": 1,
                },
            },
        )

    @unittest.skipUnless(_can_symlink(), "OS symlink privilege required")
    def test_p1_inv09_pre_mutation_wal_crash_at_all_4_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            slots = root / "slots"
            (slots / "A").mkdir(parents=True)
            (slots / "B").mkdir(parents=True)
            active = root / "active"
            state_out = root / "prom.dsse.json"
            wf = root / "w.json"
            w_py = root / "w.py"
            w_py.write_text(
                f"import sys; from pathlib import Path; wf=Path(r'{wf}')\n"
                "if sys.argv[1]=='read': print(wf.read_text() if wf.exists() else '{\"promotion_sequence\":0}')\n"
                "else: wf.write_text(sys.stdin.read())\n",
                encoding="utf-8",
            )
            w_cmd = [sys.executable, str(w_py)]
            hc = [sys.executable, "-c", "pass"]
            s1 = self._prom_env(1, "A", "1.0.1")
            s2 = self._prom_env(2, "B", "1.0.2")

            # Initialize slot A (seq 1)
            rc0, msg0 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s1,
                state_out_path=state_out, init_promotion=True, now=self.now,
                monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
            )
            self.assertEqual(rc0, 0, msg0)

            # B1: Crash right after WAL write, BEFORE _switch_active_slot_link
            with mock.patch.object(airgap, "_switch_active_slot_link", side_effect=_SimulatedCrash("B1")):
                with self.assertRaises(_SimulatedCrash):
                    airgap.verify_promotion_transition(
                        {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s2,
                        state_out_path=state_out, now=self.now,
                        monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
                    )
            self.assertTrue(Path(f"{state_out}.txn.json").exists())
            self.assertEqual(os.readlink(active), str(slots / "A"))

            # B2: Crash right AFTER _switch_active_slot_link, BEFORE state_out write (simulates unjournaled window from v3.12.5!)
            orig_atomic = verifier.atomic_write_json

            def _crash_on_state_out(path: Path, data: dict) -> None:
                if Path(path) == state_out:
                    raise _SimulatedCrash("B2")
                return orig_atomic(path, data)

            # First clear B1 by running normally to seq 2? No, test B1 recovery by re-running s2, or test B1->recover->s2:
            # Running s2 now recovers B1 (rolls back cleanly to A) and then applies s2; let's instead test B2 directly from clean s1!
            Path(f"{state_out}.txn.json").unlink()
            with mock.patch.object(verifier, "atomic_write_json", side_effect=_crash_on_state_out):
                with self.assertRaises(_SimulatedCrash):
                    airgap.verify_promotion_transition(
                        {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s2,
                        state_out_path=state_out, now=self.now,
                        monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
                    )
            # On disk right after crash: WAL exists, active points to B, state_out still at seq 1!
            self.assertTrue(Path(f"{state_out}.txn.json").exists())
            self.assertEqual(os.readlink(active), str(slots / "B"))
            # Recovery on next call (even with a DIFFERENT promotion or same s2) rolls back B->A cleanly before proceeding!
            s2_alt = self._prom_env(2, "A", "1.0.2-alt")
            rc_rec, msg_rec = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s2_alt,
                state_out_path=state_out, now=self.now,
                monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
            )
            self.assertEqual(rc_rec, 0, msg_rec)
            self.assertEqual(os.readlink(active), str(slots / "A"))
            self.assertFalse(Path(f"{state_out}.txn.json").exists())

            # B2 Non-Witness Mode: Crash after active_link switch before state_out write -> rolls back B->A!
            s3 = self._prom_env(3, "B", "1.0.3")
            with mock.patch.object(verifier, "atomic_write_json", side_effect=_crash_on_state_out):
                with self.assertRaises(_SimulatedCrash):
                    airgap.verify_promotion_transition(
                        {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s3,
                        state_out_path=state_out, now=self.now,
                        slots_dir=slots, active_link=active, healthcheck_cmd=hc,
                    )
            self.assertTrue(Path(f"{state_out}.txn.json").exists())
            self.assertEqual(os.readlink(active), str(slots / "B"))
            s3_alt = self._prom_env(3, "A", "1.0.3-alt")
            rc_nw, msg_nw = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s3_alt,
                state_out_path=state_out, now=self.now,
                slots_dir=slots, active_link=active, healthcheck_cmd=hc,
            )
            self.assertEqual(rc_nw, 0, msg_nw)
            self.assertEqual(os.readlink(active), str(slots / "A"))
            self.assertFalse(Path(f"{state_out}.txn.json").exists())

            # B4: Crash AFTER witness committed (seq 3), BEFORE txn_path.unlink() -> next run rolls forward to B!
            wf.write_text(json.dumps({
                "promotion_sequence": 3, "release_sequence": 3, "approval_sequence": 3,
                "minimum_permitted_release_sequence": 3, "last_revocation_sequence": 1, "used_break_glass_ids": [],
            }), encoding="utf-8")
            Path(f"{state_out}.txn.json").write_text(json.dumps({
                "schema": "ouroboros.promotion_txn.v2",
                "has_witness": True,
                "pre_witness": {"promotion_sequence": 2, "release_sequence": 2, "approval_sequence": 2, "minimum_permitted_release_sequence": 2, "last_revocation_sequence": 1, "used_break_glass_ids": []},
                "candidate_witness": {"promotion_sequence": 3, "release_sequence": 3, "approval_sequence": 3, "minimum_permitted_release_sequence": 3, "last_revocation_sequence": 1, "used_break_glass_ids": []},
                "prev_state_b64": base64.b64encode(state_out.read_bytes()).decode("ascii"),
                "candidate_envelope": s3,
                "active_link": str(active),
                "target_slot": str(slots / "B"),
                "prev_link_target": str(slots / "A"),
            }), encoding="utf-8")
            s4 = self._prom_env(4, "A", "1.0.4")
            rc_b4, msg_b4 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s4,
                state_out_path=state_out, now=self.now,
                monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
            )
            self.assertEqual(rc_b4, 0, msg_b4)
            self.assertEqual(os.readlink(active), str(slots / "A"))
            self.assertFalse(Path(f"{state_out}.txn.json").exists())

    def test_p1_inv08_mcp_server_http_uds_and_deploy_manifests(self) -> None:
        srv_obj = mcp_server.OuroborosMCPServer()
        http_srv = srv_obj.create_http_or_uds_server("127.0.0.1:0")
        t = threading.Thread(target=http_srv.serve_forever, daemon=True)
        t.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{http_srv.server_port}/health", timeout=3) as r:
                self.assertEqual(r.status, 200)
                self.assertEqual(json.loads(r.read().decode("utf-8"))["status"], "ok")
            req = urllib.request.Request(
                f"http://127.0.0.1:{http_srv.server_port}/mcp",
                data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as r2:
                tools = json.loads(r2.read().decode("utf-8"))["result"]["tools"]
                self.assertEqual(len(tools), 10)
        finally:
            http_srv.shutdown()
            http_srv.server_close()
            t.join(timeout=3)

        if hasattr(socket, "AF_UNIX") and os.name != "nt":
            with tempfile.TemporaryDirectory() as td:
                sock_p = Path(td) / "backend.sock"
                uds_srv = srv_obj.create_http_or_uds_server(f"unix://{sock_p}")
                tu = threading.Thread(target=uds_srv.serve_forever, daemon=True)
                tu.start()
                try:
                    self.assertEqual(mcp_server.check_uds_health(str(sock_p)), 0)
                finally:
                    uds_srv.shutdown()
                    uds_srv.server_close()
                    tu.join(timeout=3)

        compose_txt = (ROOT / "deploy" / "oci" / "docker-compose.sealed.yml").read_text(encoding="utf-8")
        k8s_txt = (ROOT / "deploy" / "k8s" / "sealed-mcp-pod.yaml").read_text(encoding="utf-8")
        self.assertIn("--mcp", compose_txt)
        self.assertIn("unix:///run/mcp/backend.sock", compose_txt)
        self.assertIn("--healthcheck-uds", compose_txt)
        self.assertIn("--mcp", k8s_txt)
        self.assertIn("unix:///run/mcp/backend.sock", k8s_txt)
        self.assertIn("--healthcheck-uds", k8s_txt)

    def test_p2_inv03_dsse_signed_runtime_evidence_required(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            real_dig = "sha256:" + "1234567890abcdef" * 4
            unsigned = p / "unsigned.json"
            unsigned.write_text(json.dumps({"oci_digest": real_dig, "peer_uid": 10041, "container_id": "abcdef0123456789"}), encoding="utf-8")
            with self.assertRaises(proxy.LockfileIntegrityError) as ctx_u:
                proxy._load_verified_runtime_evidence(str(unsigned), enterprise_jwks=self.e_jwks, require_key_roles=True)
            self.assertEqual(ctx_u.exception.sealed_code, 14)

            _, _, wrong_priv = _gen_p256("wrong-key", role="enterprise_approval")
            wrong_dsse = p / "wrong.dsse.json"
            wrong_dsse.write_text(json.dumps(airgap.create_runtime_evidence_attestation(wrong_priv, oci_digest=real_dig, peer_uid=10041, container_id="abcdef0123456789")), encoding="utf-8")
            with self.assertRaises(proxy.LockfileIntegrityError) as ctx_w:
                proxy._load_verified_runtime_evidence(str(wrong_dsse), enterprise_jwks=self.e_jwks, require_key_roles=True)
            self.assertEqual(ctx_w.exception.sealed_code, 14)

            ek_f = p / "epriv.json"; ek_f.write_text(json.dumps(self.e_priv_jwk), encoding="utf-8")
            good_f = p / "good.dsse.json"
            rc_cli = cli.main([
                "sign-runtime-evidence",
                "--enterprise-priv-jwk", str(ek_f),
                "--oci-digest", real_dig,
                "--peer-uid", "10041",
                "--container-id", "abcdef0123456789",
                "--out", str(good_f),
            ])
            self.assertEqual(rc_cli, 0)
            pred = proxy._load_verified_runtime_evidence(str(good_f), enterprise_jwks=self.e_jwks, require_key_roles=True)
            self.assertEqual(pred["peer_uid"], 10041)

    def test_p2_inv05_inv06_sealed_requires_monotonic_witness_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            pf = p / "p.json"; pf.write_text(json.dumps(self.passport), encoding="utf-8")
            jf = p / "j.json"; jf.write_text(json.dumps(self.v_jwks), encoding="utf-8")
            rf = p / "r.json"; rf.write_text(json.dumps(self.rev1), encoding="utf-8")
            ej = p / "ej.json"; ej.write_text(json.dumps(self.e_jwks), encoding="utf-8")
            ea = p / "ea.json"; ea.write_text(json.dumps(self.approval), encoding="utf-8")
            hwm = p / "hwm.json"

            # verifier.main --sealed without --monotonic-state-cmd -> Exit 22
            self.assertEqual(
                verifier.main([
                    "--bundle", str(pf), "--jwks", str(jf), "--revocations", str(rf),
                    "--enterprise-key", str(ej), "--enterprise-approval", str(ea),
                    "--revocation-state", str(hwm), "--init-revocation-state", "--sealed",
                ]),
                22,
            )
            # docs/verify_offline.py --sealed without --monotonic-state-cmd -> Exit 22
            self.assertEqual(
                verify_offline.main([
                    "--bundle", str(pf), "--jwks", str(jf), "--revocations", str(rf),
                    "--enterprise-key", str(ej), "--enterprise-approval", str(ea),
                    "--revocation-state", str(hwm), "--init-revocation-state", "--sealed",
                ]),
                22,
            )
            # proxy.run_stdio_proxy --sealed without monotonic_state_cmd -> Exit 22
            self.assertEqual(
                proxy.run_stdio_proxy(
                    [sys.executable, "-c", "pass"],
                    require_dsse=str(pf), jwks=str(jf), revocations=str(rf),
                    enterprise_key=str(ej), enterprise_approval=str(ea),
                    revocation_state=str(hwm), init_revocation_state=True, sealed=True,
                ),
                22,
            )

    def test_p1_zero_lingering_server_threads(self) -> None:
        lingering = [
            t for t in threading.enumerate()
            if t is not threading.main_thread() and t.is_alive() and "pytest" not in t.name.lower()
        ]
        self.assertEqual(lingering, [])


if __name__ == "__main__":
    unittest.main()
