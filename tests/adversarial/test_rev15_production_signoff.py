"""OS-SEALED-01 Rev 1.6 (v3.12.7) Regulated Production Sign-Off Closure Suite."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import socket
import subprocess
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
sys.path.insert(0, str(ROOT / "tests"))

from _fast_subproc import fast_true_cmd, make_file_witness_cmd  # noqa: E402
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


def _parse_compose_depends_on(compose_text: str) -> dict[str, list[str]]:
    """Zero-dependency indentation-aware parser for Compose service `depends_on` edges."""
    deps: dict[str, list[str]] = {}
    in_services = False
    cur_svc: str | None = None
    in_depends = False
    svc_indent = -1
    dep_indent = -1

    for raw in compose_text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if indent == 0:
            in_services = stripped == "services:"
            cur_svc = None
            in_depends = False
            continue
        if not in_services:
            continue
        if svc_indent == -1 or indent <= svc_indent:
            if stripped.endswith(":"):
                svc_indent = indent
                cur_svc = stripped[:-1].strip()
                deps.setdefault(cur_svc, [])
                in_depends = False
                continue
        if cur_svc is None:
            continue
        if indent > svc_indent and stripped.startswith("depends_on:"):
            in_depends = True
            dep_indent = indent
            continue
        if in_depends:
            if indent <= dep_indent:
                in_depends = False
            elif stripped.startswith("- "):
                deps[cur_svc].append(stripped[2:].strip().strip("'\""))
            elif indent == dep_indent + 2 and stripped.endswith(":"):
                deps[cur_svc].append(stripped[:-1].strip().strip("'\""))
    return deps


def _find_compose_cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    state: dict[str, int] = {}
    stack: list[str] = []
    cycles: list[list[str]] = []

    def _dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for nxt in graph.get(node, []):
            st = state.get(nxt, 0)
            if st == 1:
                idx = stack.index(nxt)
                cycles.append(stack[idx:] + [nxt])
            elif st == 0:
                _dfs(nxt)
        stack.pop()
        state[node] = 2

    for n in graph:
        if state.get(n, 0) == 0:
            _dfs(n)
    return cycles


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
            w_cmd, wf = make_file_witness_cmd(root, "w", default_json='{"promotion_sequence":0}', mode="normal")
            hc = fast_true_cmd()
            s1 = self._prom_env(1, "A", "1.0.1")
            s2 = self._prom_env(2, "B", "1.0.2")

            # Initialize slot A (seq 1)
            rc0, msg0 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s1,
                state_out_path=state_out, init_promotion=True, now=self.now,
                monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
            )
            self.assertEqual(rc0, 0, msg0)

            # Witness B1: Crash right after WAL write, BEFORE _switch_active_slot_link
            with mock.patch.object(airgap, "_switch_active_slot_link", side_effect=_SimulatedCrash("B1")):
                with self.assertRaises(_SimulatedCrash):
                    airgap.verify_promotion_transition(
                        {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s2,
                        state_out_path=state_out, now=self.now,
                        monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
                    )
            self.assertTrue(Path(f"{state_out}.txn.json").exists())
            self.assertEqual(os.readlink(active), str(slots / "A"))
            rc_b1, msg_b1 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=self._prom_env(2, "A", "1.0.2-b1"),
                state_out_path=state_out, now=self.now,
                monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
            )
            self.assertEqual(rc_b1, 0, msg_b1)
            self.assertEqual(os.readlink(active), str(slots / "A"))
            self.assertFalse(Path(f"{state_out}.txn.json").exists())

            # Witness B2: Crash right AFTER _switch_active_slot_link, BEFORE state_out write
            orig_atomic = verifier.atomic_write_json

            def _crash_on_state_out(path: Path, data: dict) -> None:
                if Path(path) == state_out:
                    raise _SimulatedCrash("B2")
                return orig_atomic(path, data)

            s3_b = self._prom_env(3, "B", "1.0.3")
            with mock.patch.object(verifier, "atomic_write_json", side_effect=_crash_on_state_out):
                with self.assertRaises(_SimulatedCrash):
                    airgap.verify_promotion_transition(
                        {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s3_b,
                        state_out_path=state_out, now=self.now,
                        monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
                    )
            self.assertTrue(Path(f"{state_out}.txn.json").exists())
            self.assertEqual(os.readlink(active), str(slots / "B"))
            rc_b2, msg_b2 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=self._prom_env(3, "A", "1.0.3-b2"),
                state_out_path=state_out, now=self.now,
                monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
            )
            self.assertEqual(rc_b2, 0, msg_b2)
            self.assertEqual(os.readlink(active), str(slots / "A"))
            self.assertFalse(Path(f"{state_out}.txn.json").exists())

            # Witness B3: Crash AFTER active_link switched to B AND state_out written (seq 4), BEFORE witness write commits!
            orig_run = subprocess.run

            def _crash_on_witness_write(cmd_arg, *args, **kwargs):
                if isinstance(cmd_arg, list) and cmd_arg and cmd_arg[-1] == "write":
                    raise _SimulatedCrash("B3")
                return orig_run(cmd_arg, *args, **kwargs)

            s4_b = self._prom_env(4, "B", "1.0.4")
            with mock.patch.object(subprocess, "run", side_effect=_crash_on_witness_write):
                with self.assertRaises(_SimulatedCrash):
                    airgap.verify_promotion_transition(
                        {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s4_b,
                        state_out_path=state_out, now=self.now,
                        monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
                    )
            # On disk right after B3 crash: active=B, state_out=seq 4, witness=seq 3!
            self.assertTrue(Path(f"{state_out}.txn.json").exists())
            self.assertEqual(os.readlink(active), str(slots / "B"))
            rc_b3, msg_b3 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=self._prom_env(4, "A", "1.0.4-b3"),
                state_out_path=state_out, now=self.now,
                monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
            )
            self.assertEqual(rc_b3, 0, msg_b3)
            self.assertEqual(os.readlink(active), str(slots / "A"))
            self.assertFalse(Path(f"{state_out}.txn.json").exists())

            # Witness B4: Crash AFTER witness committed (seq 5), BEFORE txn_path.unlink() -> rolls forward to B!
            s5_b = self._prom_env(5, "B", "1.0.5")
            wf.write_text(json.dumps({
                "promotion_sequence": 5, "release_sequence": 5, "approval_sequence": 5,
                "minimum_permitted_release_sequence": 5, "last_revocation_sequence": 1, "used_break_glass_ids": [],
            }), encoding="utf-8")
            Path(f"{state_out}.txn.json").write_text(json.dumps({
                "schema": "ouroboros.promotion_txn.v2",
                "has_witness": True,
                "pre_witness": {"promotion_sequence": 4, "release_sequence": 4, "approval_sequence": 4, "minimum_permitted_release_sequence": 4, "last_revocation_sequence": 1, "used_break_glass_ids": []},
                "candidate_witness": {"promotion_sequence": 5, "release_sequence": 5, "approval_sequence": 5, "minimum_permitted_release_sequence": 5, "last_revocation_sequence": 1, "used_break_glass_ids": []},
                "prev_state_b64": base64.b64encode(state_out.read_bytes()).decode("ascii"),
                "candidate_envelope": s5_b,
                "active_link": str(active),
                "target_slot": str(slots / "B"),
                "prev_link_target": str(slots / "A"),
            }), encoding="utf-8")
            rc_b4, msg_b4 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=self._prom_env(6, "A", "1.0.6"),
                state_out_path=state_out, now=self.now,
                monotonic_state_cmd=w_cmd, slots_dir=slots, active_link=active, healthcheck_cmd=hc, sealed=True,
            )
            self.assertEqual(rc_b4, 0, msg_b4)
            self.assertEqual(os.readlink(active), str(slots / "A"))
            self.assertFalse(Path(f"{state_out}.txn.json").exists())

            # Non-witness B1 & B2 & B4 crash recovery
            s7_b = self._prom_env(7, "B", "1.0.7")
            with mock.patch.object(airgap, "_switch_active_slot_link", side_effect=_SimulatedCrash("NW-B1")):
                with self.assertRaises(_SimulatedCrash):
                    airgap.verify_promotion_transition(
                        {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s7_b,
                        state_out_path=state_out, now=self.now,
                        slots_dir=slots, active_link=active, healthcheck_cmd=hc,
                    )
            self.assertTrue(Path(f"{state_out}.txn.json").exists())
            with mock.patch.object(verifier, "atomic_write_json", side_effect=_crash_on_state_out):
                # Recover NW-B1 cleanly first
                pass
            rc_nw1, msg_nw1 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=self._prom_env(7, "A", "1.0.7-nw1"),
                state_out_path=state_out, now=self.now,
                slots_dir=slots, active_link=active, healthcheck_cmd=hc,
            )
            self.assertEqual(rc_nw1, 0, msg_nw1)

            s8_b = self._prom_env(8, "B", "1.0.8")
            with mock.patch.object(verifier, "atomic_write_json", side_effect=_crash_on_state_out):
                with self.assertRaises(_SimulatedCrash):
                    airgap.verify_promotion_transition(
                        {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=s8_b,
                        state_out_path=state_out, now=self.now,
                        slots_dir=slots, active_link=active, healthcheck_cmd=hc,
                    )
            self.assertEqual(os.readlink(active), str(slots / "B"))
            rc_nw2, msg_nw2 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=self._prom_env(8, "A", "1.0.8-nw2"),
                state_out_path=state_out, now=self.now,
                slots_dir=slots, active_link=active, healthcheck_cmd=hc,
            )
            self.assertEqual(rc_nw2, 0, msg_nw2)
            self.assertEqual(os.readlink(active), str(slots / "A"))

            # Non-witness B4: state_out written before txn unlink -> rolls forward to B!
            s9_b = self._prom_env(9, "B", "1.0.9")
            prev_nw4 = state_out.read_bytes()
            state_out.write_text(json.dumps(s9_b), encoding="utf-8")
            Path(f"{state_out}.txn.json").write_text(json.dumps({
                "schema": "ouroboros.promotion_txn.v2",
                "has_witness": False,
                "pre_witness": {},
                "candidate_witness": {},
                "prev_state_b64": base64.b64encode(prev_nw4).decode("ascii"),
                "candidate_envelope": s9_b,
                "active_link": str(active),
                "target_slot": str(slots / "B"),
                "prev_link_target": str(slots / "A"),
            }), encoding="utf-8")
            rc_nw4, msg_nw4 = airgap.verify_promotion_transition(
                {}, None, enterprise_jwks=self.e_jwks, candidate_envelope=self._prom_env(10, "A", "1.0.10"),
                state_out_path=state_out, now=self.now,
                slots_dir=slots, active_link=active, healthcheck_cmd=hc,
            )
            self.assertEqual(rc_nw4, 0, msg_nw4)
            self.assertEqual(os.readlink(active), str(slots / "A"))
            self.assertFalse(Path(f"{state_out}.txn.json").exists())

    def test_p1_inv08_compose_dag_no_cycles_and_k8s_manifest_validity(self) -> None:
        compose_txt = (ROOT / "deploy" / "oci" / "docker-compose.sealed.yml").read_text(encoding="utf-8")
        k8s_txt = (ROOT / "deploy" / "k8s" / "sealed-mcp-pod.yaml").read_text(encoding="utf-8")

        # 1. Cycle detector MUST catch a self-dependency
        bad_graph = _parse_compose_depends_on("services:\n  mcp-backend:\n    depends_on:\n      mcp-backend:\n        condition: service_healthy\n")
        self.assertTrue(_find_compose_cycles(bad_graph))

        # 2. Live Compose file must be acyclic, with proxy -> mcp-backend and NO depends_on on mcp-backend
        graph = _parse_compose_depends_on(compose_txt)
        self.assertEqual(_find_compose_cycles(graph), [], f"Compose dependency cycle found: {graph}")
        self.assertEqual(graph.get("ouroboros-proxy"), ["mcp-backend"])
        self.assertEqual(graph.get("mcp-backend"), [])

        for txt in (compose_txt, k8s_txt):
            self.assertIn("--mcp", txt)
            self.assertIn("unix:///run/mcp/backend.sock", txt)
            self.assertIn("--healthcheck-uds", txt)
            self.assertIn("backend-oci.dsse.json", txt)

    def test_p1_inv08_mcp_server_http_and_uds_e2e_deployment_startup(self) -> None:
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
                p = Path(td)
                backend_sock = p / "backend.sock"
                proxy_sock = p / "proxy.sock"
                env = dict(os.environ)
                env["PYTHONPATH"] = str(ROOT / "src")
                proc = subprocess.Popen(
                    [sys.executable, "-S", "-m", "ouroboros_sentinel.cli", "--mcp", "--listen", f"unix://{backend_sock}"],
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                try:
                    deadline = time.monotonic() + 8.0
                    healthy = False
                    while time.monotonic() < deadline:
                        if backend_sock.exists() and mcp_server.check_uds_health(str(backend_sock), timeout=1.0) == 0:
                            healthy = True
                            break
                        time.sleep(0.05)
                    self.assertTrue(healthy, "Live UDS MCP backend did not become healthy in time")
                    self.assertEqual(cli.main(["--healthcheck-uds", str(backend_sock)]), 0)

                    # Mint full sealed credentials + lockfile + DSSE runtime evidence and route through sealed proxy
                    oci_hex = "1234567890abcdef" * 4
                    oci_dig = f"sha256:{oci_hex}"
                    passport = _dsse(
                        self.v_priv,
                        "vendor-v1",
                        {
                            "_type": "https://in-toto.io/Statement/v1",
                            "subject": [{"name": "oci://ghcr.io/nedjmekqr/ouroboros-sentinel", "digest": {"sha256": oci_hex}}],
                            "predicateType": "https://ouroboros-sentinel.dev/schemas/mcp-trust/v1",
                            "predicate": {"repository": "nedjmekqr/ouroboros-sentinel", "nonce": 400, "issued_at": self.now - 30, "expires_at": self.now + 3600, "audit_passed": True},
                        },
                    )
                    approval = airgap.create_enterprise_approval(
                        passport, self.e_priv_jwk, approvers=["ciso@acme", "sec@acme"], risk_class="low", minimum_revocation_sequence=1, now=self.now
                    )
                    lock_p = p / "mcp-lock.json"
                    lock_p.write_text(
                        json.dumps({
                            "schema": "ouroboros-mcp-lock/v2",
                            "tools": {t_def["name"]: proxy.canonical_tool_hash(t_def) for t_def in mcp_server.TOOL_DEFINITIONS},
                            "implementation": {"mode": "oci_image", "oci_digest": oci_dig},
                        }),
                        encoding="utf-8",
                    )
                    cid_val = "abcdef0123456789" * 2
                    proc_meta = ""
                    for pp in (Path(f"/proc/{proc.pid}/cgroup"), Path(f"/proc/{proc.pid}/mountinfo")):
                        if pp.is_file():
                            proc_meta += pp.read_text(encoding="utf-8", errors="ignore")
                    m_cid = re.search(r"[0-9a-f]{12,64}", proc_meta.lower())
                    if m_cid and len(set(m_cid.group(0))) > 1:
                        cid_val = m_cid.group(0)

                    ev_p = p / "backend-oci.dsse.json"
                    ev_p.write_text(json.dumps(airgap.create_runtime_evidence_attestation(self.e_priv_jwk, oci_digest=oci_dig, peer_uid=os.geteuid(), container_id=cid_val)), encoding="utf-8")
                    os.chmod(ev_p, 0o600)
                    pf = p / "p.json"; pf.write_text(json.dumps(passport), encoding="utf-8")
                    jf = p / "j.json"; jf.write_text(json.dumps(self.v_jwks), encoding="utf-8")
                    rf = p / "r.json"; rf.write_text(json.dumps(self.rev1), encoding="utf-8")
                    ej = p / "ej.json"; ej.write_text(json.dumps(self.e_jwks), encoding="utf-8")
                    ea = p / "ea.json"; ea.write_text(json.dumps(approval), encoding="utf-8")
                    hwm = p / "hwm.json"
                    w_cmd, _ = make_file_witness_cmd(p, "uds_w", default_json='{"revocation_sequence":0}', mode="normal")

                    orig_rt = Path.read_text

                    def _rt_proc(self_p: Path, *a, **kw):
                        if not m_cid and self_p.parts[:2] == ("/", "proc") and self_p.name in ("cgroup", "mountinfo"):
                            return f"0::/docker/{cid_val}\n"
                        return orig_rt(self_p, *a, **kw)

                    px_state = proxy.SentinelFirewallState(
                        lock_path=lock_p,
                        require_lock=True,
                        measured_implementation={"mode": "oci_image", "oci_digest": oci_dig},
                        require_implementation=True,
                    )
                    import socketserver as _ss
                    unix_cls = getattr(_ss, "UnixStreamServer")

                    class _UnixPx(_ss.ThreadingMixIn, unix_cls):
                        daemon_threads = True

                    with mock.patch.object(Path, "read_text", _rt_proc):
                        # Validate full startup gate + UDS peer identity
                        rc_gate, msg_gate, _ = proxy.verify_startup_passport_with_statement(
                            str(pf), jwks_path=str(jf), revocations_path=str(rf),
                            enterprise_key_path=str(ej), enterprise_approval_path=str(ea),
                            revocation_state_path=str(hwm), init_revocation_state=True,
                            monotonic_state_cmd=w_cmd, require_monotonic_witness=True,
                            require_key_roles=True, exit_profile="sealed", freshness_policy="sealed-72h",
                        )
                        self.assertEqual(rc_gate, 0, msg_gate)
                        px_srv = _UnixPx(
                            str(proxy_sock),
                            proxy._build_http_handler(
                                f"unix://{backend_sock}",
                                px_state,
                                sys.stderr,
                                5.0,
                                expected_peer_uid=os.geteuid(),
                                measured_impl={"mode": "oci_image", "oci_digest": oci_dig},
                                backend_runtime_evidence=str(ev_p),
                                enterprise_jwks=self.e_jwks,
                                require_key_roles=True,
                                sealed=True,
                            ),
                        )
                        t_px = threading.Thread(target=px_srv.serve_forever, daemon=True)
                        t_px.start()
                        try:
                            conn = proxy._UnixHTTPConnection(str(proxy_sock), timeout=5.0)
                            conn.request(
                                "POST",
                                "/mcp",
                                body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8"),
                                headers={"Content-Type": "application/json"},
                            )
                            resp = conn.getresponse()
                            self.assertEqual(resp.status, 200)
                            body = json.loads(resp.read().decode("utf-8"))
                            self.assertEqual(len(body["result"]["tools"]), 10)
                            conn.close()
                        finally:
                            px_srv.shutdown()
                            px_srv.server_close()
                            t_px.join(timeout=3)
                finally:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=2)
                    if proc.stderr is not None:
                        proc.stderr.close()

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

            self.assertEqual(
                verifier.main([
                    "--bundle", str(pf), "--jwks", str(jf), "--revocations", str(rf),
                    "--enterprise-key", str(ej), "--enterprise-approval", str(ea),
                    "--revocation-state", str(hwm), "--init-revocation-state", "--sealed",
                ]),
                22,
            )
            self.assertEqual(
                verify_offline.main([
                    "--bundle", str(pf), "--jwks", str(jf), "--revocations", str(rf),
                    "--enterprise-key", str(ej), "--enterprise-approval", str(ea),
                    "--revocation-state", str(hwm), "--init-revocation-state", "--sealed",
                ]),
                22,
            )
            self.assertEqual(
                proxy.run_stdio_proxy(
                    fast_true_cmd(),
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
