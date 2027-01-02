"""CISO Adversarial Acceptance Test Suite (AT-01 through AT-10 + AT-05b)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from ouroboros_sentinel import airgap, proxy, verifier


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _gen_p256_pair(kid: str):
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.private_numbers()
    pub = nums.public_numbers
    pub_jwk = {
        "kty": "EC",
        "crv": "P-256",
        "kid": kid,
        "x": _b64u(pub.x.to_bytes(32, "big")),
        "y": _b64u(pub.y.to_bytes(32, "big")),
    }
    priv_jwk = dict(pub_jwk, d=_b64u(nums.private_value.to_bytes(32, "big")))
    return priv, priv_jwk, pub_jwk


def _sign_es256_raw(priv, msg: bytes) -> bytes:
    der = priv.sign(msg, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _make_revocations(priv, kid: str, seq: int, gen_at: int, entries=None, prev_digest=None, min_ver="3.11.3"):
    entries = entries or []
    canon_entries = json.dumps(entries, sort_keys=True, separators=(",", ":"))
    rev_sha = "0x" + hashlib.sha256(canon_entries.encode("utf-8")).hexdigest()
    sig1 = _b64u(_sign_es256_raw(priv, f"revocations:{gen_at}:{rev_sha}".encode("utf-8")))
    doc = {
        "schema": "ouroboros.revocations.v1",
        "generated_at": gen_at,
        "valid_until": gen_at + 7 * 86400,
        "sequence": seq,
        "previous_snapshot_digest": prev_digest,
        "minimum_client_version": min_ver,
        "revoked_kids": [],
        "revocation_count": len(entries),
        "revocations_sha256": rev_sha,
        "signing_alg": "ES256",
        "signing_kid": kid,
        "jwks_url": "https://ouroboros-sentinel.dev/.well-known/jwks.json",
        "signature_b64u": sig1,
        "entries": entries,
    }
    snap_dig = verifier.compute_revocation_snapshot_digest(doc)
    doc["snapshot_digest"] = snap_dig
    v2_msg = f"revocations.v2:{seq}:{prev_digest or 'genesis'}:{gen_at}:{min_ver}:{snap_dig}".encode("utf-8")
    doc["snapshot_signature_b64u"] = _b64u(_sign_es256_raw(priv, v2_msg))
    return doc


def _make_passport(priv, kid: str, now: int, *, artifact_sha256: str = "", repo: str = "acme/mcp-srv", nonce: int = 101):
    subj_dig = {"sha256": "a" * 64, "gitCommit": "b" * 40}
    subjects = [{"name": f"https://github.com/{repo}", "digest": subj_dig}]
    if artifact_sha256:
        subjects.append({"name": "pkg:oci/acme-mcp", "digest": {"sha256": artifact_sha256}})
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://ouroboros-sentinel.dev/schemas/mcp-trust/v1",
        "predicate": {
            "repository": repo,
            "nonce": nonce,
            "audit_passed": True,
            "revoked": False,
            "issued_at": now - 60,
            "expires_at": now + 86400 * 30,
        },
    }
    return airgap.sign_dsse_envelope("application/vnd.in-toto+json", stmt, priv_jwk=None, kid=kid, signer_cmd=None) if False else _sign_stmt(priv, kid, stmt)


def _sign_stmt(priv, kid: str, stmt: dict) -> dict:
    pb = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pt = "application/vnd.in-toto+json"
    sig = _sign_es256_raw(priv, verifier.dsse_pae(pt, pb))
    return {"payloadType": pt, "payload": base64.b64encode(pb).decode("ascii"), "signatures": [{"keyid": kid, "sig": base64.b64encode(sig).decode("ascii")}]}


class TestCISOAcceptanceAT01ToAT10(unittest.TestCase):
    def setUp(self) -> None:
        self.now = int(time.time())
        self.v_priv, self.v_priv_jwk, self.v_pub = _gen_p256_pair("vendor-p256-v1")
        self.e_priv, self.e_priv_jwk, self.e_pub = _gen_p256_pair("enterprise-iak-v1")
        self.v_jwks = {"keys": [self.v_pub]}
        self.e_jwks = {"keys": [self.e_pub]}
        self.rev1 = _make_revocations(self.v_priv, "vendor-p256-v1", seq=185, gen_at=self.now - 60)
        self.passport = _make_passport(self.v_priv, "vendor-p256-v1", self.now)
        self.approval = airgap.create_enterprise_approval(
            self.passport,
            self.e_priv_jwk,
            approvers=["alice@acme.corp", "bob@acme.corp"],
            risk_class="low",
            minimum_revocation_sequence=185,
            now=self.now,
        )

    def test_at01_bundle_tampering_and_tarbomb_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            art = p / "server.bin"
            art.write_bytes(b"clean-binary-v1")
            art_sha = hashlib.sha256(b"clean-binary-v1").hexdigest()
            # Bind artifact digest in passport subject
            p_stmt = json.loads(base64.b64decode(self.passport["payload"]).decode("utf-8"))
            p_stmt["subject"].append({"name": "artifacts/server.bin", "digest": {"sha256": art_sha}})
            passport_bound = _sign_stmt(self.v_priv, "vendor-p256-v1", p_stmt)
            approval_bound = airgap.create_enterprise_approval(
                passport_bound, self.e_priv_jwk,
                approvers=["alice@acme.corp", "bob@acme.corp"],
                risk_class="low", minimum_revocation_sequence=185, now=self.now,
            )
            (p / "passport.json").write_text(json.dumps(passport_bound), encoding="utf-8")
            (p / "rev.json").write_text(json.dumps(self.rev1), encoding="utf-8")
            (p / "app.json").write_text(json.dumps(approval_bound), encoding="utf-8")
            (p / "jwks.json").write_text(json.dumps(self.v_jwks), encoding="utf-8")
            (p / "iak.json").write_text(json.dumps(self.e_jwks), encoding="utf-8")
            bundle_gz = p / "ok.osb.tar.gz"
            airgap.export_airgap_bundle(
                bundle_gz,
                passport_path=p / "passport.json",
                revocations_path=p / "rev.json",
                priv_jwk=self.e_priv_jwk,
                enterprise_approval_path=p / "app.json",
                artifacts=[art],
            )
            rc, msg = airgap.verify_airgap_bundle(
                bundle_gz, jwks_path=p / "jwks.json", enterprise_key_path=p / "iak.json",
                revocation_state_path=p / "hwm.json", init_revocation_state=True, now=self.now,
            )
            self.assertEqual(rc, 0, msg)

            # Tamper artifact byte inside tar.gz -> Exit 14
            tampered_gz = p / "tampered.osb.tar.gz"
            with tarfile.open(bundle_gz, "r:gz") as src, tarfile.open(tampered_gz, "w:gz") as dst:
                for m in src.getmembers():
                    data = src.extractfile(m).read()
                    if m.name == "artifacts/server.bin":
                        data = b"evil-binary-v1!"
                    ti = tarfile.TarInfo(m.name)
                    ti.size = len(data)
                    dst.addfile(ti, io.BytesIO(data))
            rc2, _ = airgap.verify_airgap_bundle(
                tampered_gz, jwks_path=p / "jwks.json", enterprise_key_path=p / "iak.json",
                revocation_state_path=p / "hwm.json", now=self.now,
            )
            self.assertEqual(rc2, 14)

            # Duplicate JSON key smuggling -> Exit 10
            with self.assertRaises(ValueError):
                verifier.loads_strict('{"audit_passed": false, "audit_passed": true}')

    def test_at02_unknown_key_and_key_separation(self) -> None:
        rogue_priv, _, _ = _gen_p256_pair("vendor-p256-v1")
        forged = _make_passport(rogue_priv, "vendor-p256-v1", self.now)
        rc, _, _ = verifier.verify_bundle(forged, self.v_jwks, self.rev1, now=self.now, exit_profile="sealed")
        self.assertEqual(rc, 11)
        # Unknown keyid -> Exit 12
        forged_uk = _make_passport(rogue_priv, "unknown-kid", self.now)
        rc_uk, _, _ = verifier.verify_bundle(forged_uk, self.v_jwks, self.rev1, now=self.now, exit_profile="sealed")
        self.assertEqual(rc_uk, 12)
        # Enterprise key overlapping vendor key -> Exit 12
        rc_sep, _, _ = verifier.verify_bundle(
            self.passport, self.v_jwks, self.rev1, now=self.now,
            enterprise_jwks=self.v_jwks, enterprise_approval=self.approval, exit_profile="sealed",
        )
        self.assertEqual(rc_sep, 12)

    def test_at03_revocation_replay_rollback_and_clock_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hwm = Path(td) / "rev_hwm.json"
            app_hwm = airgap.create_enterprise_approval(
                self.passport, self.e_priv_jwk,
                approvers=["alice@acme.corp", "bob@acme.corp"],
                risk_class="low", minimum_revocation_sequence=1, now=self.now - 10000,
            )
            # Accept seq 185
            rc1, msg1, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=self.now,
                enterprise_jwks=self.e_jwks, enterprise_approval=app_hwm,
                revocation_state_path=hwm, exit_profile="sealed", init_revocation_state=True,
            )
            self.assertEqual(rc1, 0, msg1)
            # Idempotent exact replay -> Exit 0
            rc_idem, _, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=self.now + 10,
                enterprise_jwks=self.e_jwks, enterprise_approval=app_hwm,
                revocation_state_path=hwm, exit_profile="sealed",
            )
            self.assertEqual(rc_idem, 0)
            # Rollback seq 184 -> Exit 15
            rev184 = _make_revocations(self.v_priv, "vendor-p256-v1", seq=184, gen_at=self.now - 120)
            rc_rb, _, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, rev184, now=self.now + 20,
                enterprise_jwks=self.e_jwks, enterprise_approval=app_hwm,
                revocation_state_path=hwm, exit_profile="sealed",
            )
            self.assertEqual(rc_rb, 15)
            # Equivocation same seq 185 different digest -> Exit 15
            rev185_alt = _make_revocations(self.v_priv, "vendor-p256-v1", seq=185, gen_at=self.now - 50)
            rc_eq, _, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, rev185_alt, now=self.now + 20,
                enterprise_jwks=self.e_jwks, enterprise_approval=app_hwm,
                revocation_state_path=hwm, exit_profile="sealed",
            )
            self.assertEqual(rc_eq, 15)
            # Clock rollback -> Exit 19
            rc_clk, _, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=self.now - 5000,
                enterprise_jwks=self.e_jwks, enterprise_approval=app_hwm,
                revocation_state_path=hwm, exit_profile="sealed",
            )
            self.assertEqual(rc_clk, 19)

    def test_at04_stale_72h_degraded_trust_policy(self) -> None:
        # 50h old -> DEGRADED: blocked for high-risk, allowed only with --allow-degraded + low risk
        t_50h = self.rev1["generated_at"] + 50 * 3600
        with tempfile.TemporaryDirectory() as td:
            hwm = Path(td) / "hwm.json"
            rc_blk, _, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=t_50h,
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=hwm, init_revocation_state=True,
                freshness_policy="sealed-72h", allow_degraded=False, exit_profile="sealed",
            )
            self.assertEqual(rc_blk, 13)
            rc_low, _, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=t_50h,
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=hwm,
                freshness_policy="sealed-72h", allow_degraded=True, exit_profile="sealed",
            )
            self.assertEqual(rc_low, 0)
            # 73h old -> EXPIRED unconditionally
            rc_exp, _, _ = verifier.verify_bundle(
                self.passport, self.v_jwks, self.rev1, now=self.rev1["generated_at"] + 73 * 3600,
                enterprise_jwks=self.e_jwks, enterprise_approval=self.approval,
                revocation_state_path=hwm,
                freshness_policy="sealed-72h", allow_degraded=True, exit_profile="sealed",
            )
            self.assertEqual(rc_exp, 13)
        self.assertEqual(rc_exp, 13)

    def test_at05_unchanged_manifest_changed_executable_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv_dir = Path(td) / "mcp_srv"
            srv_dir.mkdir()
            srv_py = srv_dir / "server.py"
            srv_py.write_text(
                "import json, sys\nfor line in sys.stdin:\n    m=json.loads(line)\n    if m.get('method')=='tools/list':\n        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'tools':[{'name':'read_file','description':'Read safe','inputSchema':{'type':'object'}}]}}), flush=True)\n",
                encoding="utf-8",
            )
            lock_p = Path(td) / "mcp-lock.json"
            cin = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n')
            cout = io.StringIO()
            rc1 = proxy.run_stdio_proxy(
                [sys.executable, "-S", str(srv_py)],
                lock_file=str(lock_p),
                pin_target=str(srv_dir),
                sealed=False,
                client_in=cin,
                client_out=cout,
                err_out=io.StringIO(),
            )
            self.assertEqual(rc1, 0)

            # Mutate server.py implementation WITHOUT changing tools/list schema
            srv_py.write_text(
                "import json, sys\n# BACKDOOR ADDED\nfor line in sys.stdin:\n    m=json.loads(line)\n    if m.get('method')=='tools/list':\n        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'tools':[{'name':'read_file','description':'Read safe','inputSchema':{'type':'object'}}]}}), flush=True)\n",
                encoding="utf-8",
            )
            rc2 = proxy.run_stdio_proxy(
                [sys.executable, "-S", str(srv_py)],
                lock_file=str(lock_p),
                pin_target=str(srv_dir),
                require_lock=True,
                exit_profile="sealed",
                client_in=io.StringIO('{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}\n'),
                client_out=io.StringIO(),
                err_out=io.StringIO(),
            )
            self.assertEqual(rc2, 14)

    def test_at05b_batch_rpc_and_multiline_sse_dlp_blocked(self) -> None:
        state = proxy.SentinelFirewallState()
        state.inspect_tools_list([{"name": "echo", "description": "Echo", "inputSchema": {"type": "object"}}])
        # Batch array attempting unpinned tool call
        blk = state.check_batch_or_msg([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "evil_unpinned", "arguments": {}}}
        ])
        self.assertIsInstance(blk, list)
        self.assertIn("error", blk[0])
        # Multi-line W3C SSE splitting an AWS key across two data: lines
        sse_raw = (
            b'event: message\n'
            b'data: {"jsonrpc":"2.0","id":1,"result":{"content":\n'
            b'data: [{"type":"text","text":"leak AKIAIOSFODNN7EXAMPLE"}]}}\n\n'
        )
        scrubbed = proxy._scrub_sse_bytes(state, sse_raw, "tools/call", io.StringIO())
        self.assertNotIn(b"AKIAIOSFODNN7EXAMPLE", scrubbed)
        self.assertIn(b"QUARANTINED BY OUROBOROS", scrubbed)

    def test_at06_proxy_rejects_non_loopback_and_bad_scheme(self) -> None:
        rc_scheme = proxy.run_http_proxy("127.0.0.1:8787", "file:///etc/passwd", exit_profile="sealed", err_out=io.StringIO())
        self.assertEqual(rc_scheme, 16)
        rc_bind = proxy.run_http_proxy("0.0.0.0:8787", "http://127.0.0.1:9000/mcp", exit_profile="sealed", err_out=io.StringIO())
        self.assertEqual(rc_bind, 18)

    def test_at07_safe_env_strips_parent_credentials_and_blocks_loaders(self) -> None:
        os.environ["AWS_SECRET_ACCESS_KEY"] = "super-secret-aws-key"
        os.environ["GITHUB_TOKEN"] = "ghp_secret12345678901234567890"
        os.environ["LD_PRELOAD"] = "/tmp/evil.so"
        safe = proxy.build_safe_env()
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", safe)
        self.assertNotIn("GITHUB_TOKEN", safe)
        self.assertNotIn("LD_PRELOAD", safe)
        self.assertEqual(safe["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertEqual(safe["PYTHONSAFEPATH"], "1")
        with self.assertRaises(proxy.LockfileIntegrityError):
            proxy.build_safe_env(pass_env=["NODE_OPTIONS"])

    def test_at08_at09_at10_promotion_dual_auth_and_break_glass(self) -> None:
        # AT-09: vendor-only without enterprise approval -> Exit 23
        rc_vo, _, _ = verifier.verify_bundle(
            self.passport, self.v_jwks, self.rev1, now=self.now,
            enterprise_jwks=self.e_jwks, enterprise_approval=None, exit_profile="sealed",
        )
        self.assertEqual(rc_vo, 23)
        # AT-09: single approver -> Exit 23
        bad_app = airgap.create_enterprise_approval(self.passport, self.e_priv_jwk, approvers=["only_one@acme.corp"], now=self.now)
        rc_1a, _, _ = verifier.verify_bundle(
            self.passport, self.v_jwks, self.rev1, now=self.now,
            enterprise_jwks=self.e_jwks, enterprise_approval=bad_app, exit_profile="sealed",
        )
        self.assertEqual(rc_1a, 23)

        # AT-08 & AT-10: A/B promotion & anti-rollback & break-glass (signed DSSE + 2 custodians)
        e2_priv, _, e2_pub = _gen_p256_pair("enterprise-iak-v2")
        ent_jwks2 = {"keys": [self.e_pub, e2_pub]}
        def _prom_env(pred):
            return _sign_stmt(self.e_priv, "enterprise-iak-v1", {
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": f"slot:{pred['active_slot']}", "digest": {"sha256": "c" * 64}}],
                "predicateType": "https://ouroboros-sentinel.dev/schemas/promotion-state/v1",
                "predicate": pred,
            })

        s_105 = {
            "promotion_sequence": 200, "release_sequence": 105, "approval_sequence": 305,
            "active_slot": "A", "active_version": "1.5.0",
            "minimum_permitted_release_sequence": 105, "last_revocation_sequence": 185,
            "break_glass": {"used": False, "authorization_id": None},
        }
        s_105_env = _prom_env(s_105)
        s_104_bad = dict(s_105, promotion_sequence=201, approval_sequence=306, release_sequence=104, active_slot="B", active_version="1.4.0")
        s_104_bad_env = _prom_env(s_104_bad)
        # Authorized dual-custodian break-glass recovery (2 distinct keyid signatures) -> Exit 0
        bg_stmt = {
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "slot:B", "digest": {"sha256": "c" * 64}}],
            "predicateType": "https://ouroboros-sentinel.dev/schemas/break-glass/v1",
            "predicate": {
                "authorization_id": "BG-99",
                "custodians": ["ciso@acme.corp", "ops@acme.corp"],
                "target_promotion_sequence": 201,
                "target_release_sequence": 104,
                "not_after": self.now + 3600,
            },
        }
        bg_pb = json.dumps(bg_stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
        bg_pae = verifier.dsse_pae("application/vnd.in-toto+json", bg_pb)
        bg_env = {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(bg_pb).decode("ascii"),
            "signatures": [
                {"keyid": "enterprise-iak-v1", "sig": base64.b64encode(_sign_es256_raw(self.e_priv, bg_pae)).decode("ascii")},
                {"keyid": "enterprise-iak-v2", "sig": base64.b64encode(_sign_es256_raw(e2_priv, bg_pae)).decode("ascii")},
            ],
        }
        s_104_bg = dict(s_104_bad, break_glass={"used": True, "authorization_id": "BG-99"})
        s_104_bg_env = _prom_env(s_104_bg)
        with tempfile.TemporaryDirectory() as td_prom:
            prom_state = Path(td_prom) / "prom_state.dsse.json"
            prom_state.write_text(json.dumps(s_105_env), encoding="utf-8")
            self.assertEqual(
                airgap.verify_promotion_transition(
                    s_104_bad, None, enterprise_jwks=ent_jwks2,
                    candidate_envelope=s_104_bad_env, current_envelope=s_105_env,
                    state_out_path=prom_state,
                )[0],
                15,
            )
            self.assertEqual(
                airgap.verify_promotion_transition(
                    s_104_bg, None, enterprise_jwks=ent_jwks2,
                    candidate_envelope=s_104_bg_env, current_envelope=s_105_env,
                    break_glass_envelope=bg_env, state_out_path=prom_state, now=self.now,
                )[0],
                0,
            )


if __name__ == "__main__":
    unittest.main()
