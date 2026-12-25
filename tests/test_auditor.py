"""Tests for OuroborosAuditor (AST, PEP 8, and 7 CWE static checks)."""

import unittest

from ouroboros_sentinel.auditor.engine import OuroborosAuditor


class TestOuroborosAuditor(unittest.TestCase):
    def test_empty_input_rejected(self) -> None:
        report = OuroborosAuditor.audit_code_or_patch("   ")
        self.assertFalse(report.passed)
        self.assertEqual(report.findings[0].cwe_id, "EMPTY-INPUT")

    def test_syntax_error_flagged(self) -> None:
        report = OuroborosAuditor.audit_code_or_patch("def broken(:\n    pass\n")
        self.assertFalse(report.passed)
        self.assertFalse(report.ast_valid)
        self.assertTrue(any(f.cwe_id == "AST-SYNTAX" for f in report.findings))

    def test_vulnerable_handler_detects_cwe862_and_cwe639(self) -> None:
        vuln = (
            "def withdraw_vault(vault_id):\n"
            "    return db.get_by_id(vault_id)\n"
        )
        report = OuroborosAuditor.audit_code_or_patch(vuln)
        cwe_ids = {f.cwe_id for f in report.findings}
        self.assertFalse(report.passed)
        self.assertIn("CWE-862", cwe_ids)
        self.assertIn("CWE-639", cwe_ids)

    def test_authorized_handler_passes(self) -> None:
        safe = (
            "@require_auth\n"
            "def withdraw_vault(vault_id, current_user):\n"
            "    vault = db.get_by_id(vault_id)\n"
            "    assert vault.owner == current_user.id\n"
            "    return vault\n"
        )
        report = OuroborosAuditor.audit_code_or_patch(safe)
        self.assertTrue(report.passed)
        self.assertEqual(report.findings, [])

    def test_diff_extraction_and_pep8_limit(self) -> None:
        diff = (
            "--- a/app.py\n"
            "+++ b/app.py\n"
            "@@ -1,1 +1,2 @@\n"
            "+x = '" + ("a" * 95) + "'\n"
        )
        report = OuroborosAuditor.audit_code_or_patch(diff)
        self.assertFalse(report.passed)
        self.assertFalse(report.pep8_compliant)
        self.assertTrue(any(f.cwe_id == "PEP8-E501" for f in report.findings))

    def test_cwe862_exempts_public_endpoints(self) -> None:
        public_names = (
            "login",
            "register",
            "signup",
            "token",
            "refresh_token",
            "health",
            "livez",
            "readyz",
            "webhook",
        )
        for name in public_names:
            src = f"@app.post('/{name}')\ndef {name}(payload):\n    return payload\n"
            report = OuroborosAuditor.audit_code_or_patch(src)
            self.assertTrue(report.passed, f"Public endpoint '{name}' failed audit")
            self.assertEqual(report.findings, [])

    def test_cwe862_still_flags_unprotected_post_route(self) -> None:
        src = (
            "@app.post('/orders')\n"
            "def create_order(payload):\n"
            "    return payload\n"
        )
        report = OuroborosAuditor.audit_code_or_patch(src)
        self.assertFalse(report.passed)
        self.assertIn("CWE-862", {f.cwe_id for f in report.findings})

    def test_cwe78_command_injection_detected(self) -> None:
        samples = (
            "import os\nos.system('rm -rf /tmp/x')\n",
            "import os\nos.popen('id')\n",
            "import subprocess\nsubprocess.run(cmd, shell=True)\n",
            "import subprocess\nsubprocess.Popen(cmd, shell=True)\n",
        )
        for src in samples:
            report = OuroborosAuditor.audit_code_or_patch(src)
            self.assertFalse(report.passed)
            self.assertIn("CWE-78", {f.cwe_id for f in report.findings})

    def test_cwe78_safe_subprocess_passes(self) -> None:
        src = (
            "import subprocess\n"
            "subprocess.run(['ls', '-la'], shell=False)\n"
            "subprocess.check_output(['echo', 'ok'])\n"
        )
        report = OuroborosAuditor.audit_code_or_patch(src)
        self.assertTrue(report.passed)
        self.assertEqual(report.findings, [])

    def test_cwe94_eval_and_exec_detected(self) -> None:
        for src in ("x = eval(user_expr)\n", "exec(untrusted_code)\n"):
            report = OuroborosAuditor.audit_code_or_patch(src)
            self.assertFalse(report.passed)
            self.assertIn("CWE-94", {f.cwe_id for f in report.findings})

    def test_cwe94_method_eval_not_flagged(self) -> None:
        report = OuroborosAuditor.audit_code_or_patch("model.eval()\n")
        self.assertTrue(report.passed)
        self.assertEqual(report.findings, [])

    def test_cwe502_unsafe_deserialization_detected(self) -> None:
        samples = (
            "import pickle\npickle.loads(raw)\n",
            "import pickle\npickle.load(fh)\n",
            "import marshal\nmarshal.loads(raw)\n",
            "import yaml\nyaml.load(raw)\n",
            "import yaml\nyaml.load(raw, Loader=yaml.FullLoader)\n",
        )
        for src in samples:
            report = OuroborosAuditor.audit_code_or_patch(src)
            self.assertFalse(report.passed)
            self.assertIn("CWE-502", {f.cwe_id for f in report.findings})

    def test_cwe502_safe_yaml_passes(self) -> None:
        src = (
            "import yaml\n"
            "a = yaml.safe_load(raw)\n"
            "b = yaml.load(raw, Loader=yaml.SafeLoader)\n"
            "c = yaml.load(raw, yaml.SafeLoader)\n"
        )
        report = OuroborosAuditor.audit_code_or_patch(src)
        self.assertTrue(report.passed)
        self.assertEqual(report.findings, [])

    def test_cwe89_sql_injection_detected(self) -> None:
        samples = (
            'cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n',
            'cursor.execute("DELETE FROM items WHERE id = %s" % item_id)\n',
            'cursor.executemany("INSERT INTO t VALUES (" + v + ")", rows)\n',
            'db.cursor().execute(f"DROP TABLE {tbl}")\n',
            'cursor.execute("UPDATE accounts SET x = " + val)\n',
        )
        for src in samples:
            report = OuroborosAuditor.audit_code_or_patch(src)
            self.assertFalse(report.passed)
            self.assertIn("CWE-89", {f.cwe_id for f in report.findings})

    def test_cwe89_parameterized_query_passes(self) -> None:
        src = (
            'cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))\n'
            'runner.execute(f"job-{name}")\n'
        )
        report = OuroborosAuditor.audit_code_or_patch(src)
        self.assertTrue(report.passed)
        self.assertEqual(report.findings, [])

    def test_cwe798_hardcoded_secrets_detected(self) -> None:
        hex64 = "a1b2c3d4" * 8
        samples = (
            f'private_key = "{hex64}"\n',
            f'priv_key: str = "0x{hex64}"\n',
            f'mnemonic = "{hex64}"\n',
            'OPENAI_KEY = "sk-proj-supersecret12345"\n',
            'GH_TOKEN = "ghp_1234567890abcdef"\n',
            'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n',
        )
        for src in samples:
            report = OuroborosAuditor.audit_code_or_patch(src)
            self.assertFalse(report.passed)
            self.assertIn("CWE-798", {f.cwe_id for f in report.findings})

    def test_cwe798_env_loaded_secrets_pass(self) -> None:
        src = (
            "import os\n"
            'private_key = os.getenv("PRIVATE_KEY", "")\n'
            'priv_key = "not-a-hex-key"\n'
        )
        report = OuroborosAuditor.audit_code_or_patch(src)
        self.assertTrue(report.passed)
        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
