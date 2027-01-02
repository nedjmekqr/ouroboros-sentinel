"""Self-verification tests for Client v3.12.7 release provenance, Sigstore SLSA chain, and archive integrity."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
from pathlib import Path
import tarfile
import unittest
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from ouroboros_sentinel import __version__ as CLIENT_VERSION
from ouroboros_sentinel import verifier

REPO_ROOT = Path(__file__).resolve().parents[2]

# Official Sigstore Production Public Good Fulcio Intermediate & Root CA (O=sigstore.dev)
SIGSTORE_FULCIO_INTERMEDIATE_PEM = b"""-----BEGIN CERTIFICATE-----
MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV7
7LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS
0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYB
BQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjp
KFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZI
zj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJR
nZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsP
mygUY7Ii2zbdCdliiow=
-----END CERTIFICATE-----
"""

SIGSTORE_FULCIO_ROOT_PEM = b"""-----BEGIN CERTIFICATE-----
MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7
XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB07ceb3LP0OIOZdxex
X69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9gg92j
YzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRY
wB5fkUWlZql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQ
KsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCM
WP/WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9
TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ
-----END CERTIFICATE-----
"""


class TestReleaseProvenance(unittest.TestCase):
    def test_version_matches_3126(self) -> None:
        self.assertEqual(CLIENT_VERSION, "3.12.7")

    def test_archive_release_provenance_sigstore_and_wheel_equivalence_when_bundled(self) -> None:
        prov_path = REPO_ROOT / "RELEASE_PROVENANCE.json"
        prov_dsse_path = REPO_ROOT / "RELEASE_PROVENANCE.dsse.json"
        rel_dir = REPO_ROOT / "release_artifacts"
        if not (prov_path.exists() and prov_dsse_path.exists() and rel_dir.is_dir()):
            self.skipTest("release_artifacts/ provenance bundle only present in packaged public audit pack")

        prov = verifier.loads_strict(prov_path.read_text(encoding="utf-8"))
        prov_dsse = verifier.loads_strict(prov_dsse_path.read_text(encoding="utf-8"))

        whl = rel_dir / "ouroboros_sentinel-3.12.7-py3-none-any.whl"
        sdist = rel_dir / "ouroboros_sentinel-3.12.7.tar.gz"
        slsa_path = rel_dir / "github_slsa_provenance.json"
        self.assertTrue(whl.is_file())
        self.assertTrue(sdist.is_file())
        self.assertTrue(slsa_path.is_file())

        whl_sha = hashlib.sha256(whl.read_bytes()).hexdigest()
        sdist_sha = hashlib.sha256(sdist.read_bytes()).hexdigest()

        # 1. Cryptographically verify Sigstore Fulcio -> GitHub Actions SLSA provenance over wheel & sdist
        slsa_doc = verifier.loads_strict(slsa_path.read_text(encoding="utf-8"))
        att_bundle = slsa_doc["attestations"][0]["bundle"]
        vm = att_bundle["verificationMaterial"]
        leaf_cert = x509.load_der_x509_certificate(base64.b64decode(vm["certificate"]["rawBytes"]))
        inter_cert = x509.load_pem_x509_certificate(SIGSTORE_FULCIO_INTERMEDIATE_PEM)
        root_cert = x509.load_pem_x509_certificate(SIGSTORE_FULCIO_ROOT_PEM)

        inter_cert.verify_directly_issued_by(root_cert)
        leaf_cert.verify_directly_issued_by(inter_cert)

        tlog_time = datetime.datetime.fromtimestamp(
            int(vm["tlogEntries"][0]["integratedTime"]), tz=datetime.timezone.utc
        )
        self.assertGreaterEqual(tlog_time, leaf_cert.not_valid_before_utc)
        self.assertLessEqual(tlog_time, leaf_cert.not_valid_after_utc)

        san_uris = leaf_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
            x509.UniformResourceIdentifier
        )
        self.assertIn(
            "https://github.com/nedjmekqr/ouroboros-sentinel/.github/workflows/publish-pypi.yml@refs/tags/v3.12.7",
            san_uris,
        )
        oidc_issuer = leaf_cert.extensions.get_extension_for_oid(
            x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.1")
        ).value.value.decode("utf-8", errors="replace")
        self.assertIn("https://token.actions.githubusercontent.com", oidc_issuer)

        dsse_env = att_bundle["dsseEnvelope"]
        slsa_pt = dsse_env["payloadType"]
        slsa_pb = base64.b64decode(dsse_env["payload"])
        slsa_sig = base64.b64decode(dsse_env["signatures"][0]["sig"])
        slsa_pae = verifier.dsse_pae(slsa_pt, slsa_pb)
        leaf_cert.public_key().verify(slsa_sig, slsa_pae, ec.ECDSA(hashes.SHA256()))

        slsa_stmt = verifier.loads_strict(slsa_pb.decode("utf-8"))
        slsa_digests = {s["digest"]["sha256"] for s in slsa_stmt.get("subject", []) if isinstance(s, dict)}
        self.assertIn(whl_sha, slsa_digests)
        self.assertIn(sdist_sha, slsa_digests)

        # 2. Extract release-manifest-jwks.json from the Sigstore-verified sdist and verify RELEASE_PROVENANCE.dsse.json
        with tarfile.open(sdist, "r:gz") as tf:
            jwks_member = tf.getmember("ouroboros_sentinel-3.12.7/docs/release-manifest-jwks.json")
            jwks_f = tf.extractfile(jwks_member)
            assert jwks_f is not None
            sdist_jwks_bytes = jwks_f.read()
        self.assertEqual(sdist_jwks_bytes, (REPO_ROOT / "docs" / "release-manifest-jwks.json").read_bytes())
        jwks = verifier.loads_strict(sdist_jwks_bytes.decode("utf-8"))

        for force_stdlib in (False, True):
            ok, err, stmt, _, _, _, _ = verifier.verify_dsse_envelope(
                prov_dsse,
                jwks,
                expected_role="release_manifest",
                require_role=True,
                force_stdlib=force_stdlib,
            )
            self.assertTrue(ok, err)
            self.assertIsNotNone(stmt)

        # 3. Verify every file in archive (except provenance files themselves) is hashed
        recorded = {e["path"]: e for e in prov.get("files", [])}
        for fp in sorted(REPO_ROOT.rglob("*")):
            if not fp.is_file():
                continue
            rel = fp.relative_to(REPO_ROOT).as_posix()
            if rel in ("RELEASE_PROVENANCE.json", "RELEASE_PROVENANCE.dsse.json"):
                continue
            if "__pycache__" in rel or ".pytest_cache" in rel or ".mypy_cache" in rel:
                continue
            self.assertIn(rel, recorded, f"Unlisted archive file: {rel}")
            blob = fp.read_bytes()
            self.assertEqual(len(blob), recorded[rel]["size"], rel)
            self.assertEqual(hashlib.sha256(blob).hexdigest(), recorded[rel]["sha256"], rel)

        # 4. Verify PyPI wheel & sdist match src/ouroboros_sentinel/*.py byte-for-byte
        src_files = {
            f"ouroboros_sentinel/{p.name}": p.read_bytes()
            for p in sorted((REPO_ROOT / "src" / "ouroboros_sentinel").glob("*.py"))
        }
        with zipfile.ZipFile(whl, "r") as zf:
            for rel, expected_bytes in src_files.items():
                self.assertEqual(zf.read(rel), expected_bytes, f"Wheel mismatch on {rel}")
        with tarfile.open(sdist, "r:gz") as tf:
            for rel, expected_bytes in src_files.items():
                member = tf.getmember(f"ouroboros_sentinel-3.12.7/src/{rel}")
                f_obj = tf.extractfile(member)
                assert f_obj is not None
                self.assertEqual(f_obj.read(), expected_bytes, f"Sdist mismatch on {rel}")


if __name__ == "__main__":
    unittest.main()
