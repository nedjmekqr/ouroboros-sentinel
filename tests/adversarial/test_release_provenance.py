"""Self-verification tests for Client v3.12.4 release provenance and archive integrity."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tarfile
import unittest
import zipfile

from ouroboros_sentinel import __version__ as CLIENT_VERSION
from ouroboros_sentinel import verifier

REPO_ROOT = Path(__file__).resolve().parents[2]


class TestReleaseProvenance(unittest.TestCase):
    def test_version_matches_3125(self) -> None:
        self.assertEqual(CLIENT_VERSION, "3.12.5")

    def test_archive_release_provenance_and_wheel_equivalence_when_bundled(self) -> None:
        prov_path = REPO_ROOT / "RELEASE_PROVENANCE.json"
        prov_dsse_path = REPO_ROOT / "RELEASE_PROVENANCE.dsse.json"
        rel_dir = REPO_ROOT / "release_artifacts"
        if not (prov_path.exists() and prov_dsse_path.exists() and rel_dir.is_dir()):
            self.skipTest("release_artifacts/ provenance bundle only present in packaged public audit pack")

        prov = verifier.loads_strict(prov_path.read_text(encoding="utf-8"))
        prov_dsse = verifier.loads_strict(prov_dsse_path.read_text(encoding="utf-8"))
        pub_jwk = verifier.loads_strict((rel_dir / "audit_pack_manifest_pub.jwk.json").read_text(encoding="utf-8"))
        jwks = {"keys": [pub_jwk]}

        for force_stdlib in (False, True):
            ok, err, stmt, _, _, _, _ = verifier.verify_dsse_envelope(
                prov_dsse, jwks, force_stdlib=force_stdlib
            )
            self.assertTrue(ok, err)
            self.assertIsNotNone(stmt)

        # Verify every file in archive (except provenance files themselves) is hashed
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

        # Verify PyPI wheel & sdist match src/ouroboros_sentinel/*.py byte-for-byte
        whl = rel_dir / "ouroboros_sentinel-3.12.5-py3-none-any.whl"
        sdist = rel_dir / "ouroboros_sentinel-3.12.5.tar.gz"
        self.assertTrue(whl.is_file())
        self.assertTrue(sdist.is_file())

        src_files = {
            f"ouroboros_sentinel/{p.name}": p.read_bytes()
            for p in sorted((REPO_ROOT / "src" / "ouroboros_sentinel").glob("*.py"))
        }
        with zipfile.ZipFile(whl, "r") as zf:
            for rel, expected_bytes in src_files.items():
                self.assertEqual(zf.read(rel), expected_bytes, f"Wheel mismatch on {rel}")
        with tarfile.open(sdist, "r:gz") as tf:
            for rel, expected_bytes in src_files.items():
                member = tf.getmember(f"ouroboros_sentinel-3.12.5/src/{rel}")
                f_obj = tf.extractfile(member)
                assert f_obj is not None
                self.assertEqual(f_obj.read(), expected_bytes, f"Sdist mismatch on {rel}")


if __name__ == "__main__":
    unittest.main()
