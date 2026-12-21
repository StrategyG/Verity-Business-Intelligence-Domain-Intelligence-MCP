"""Kunci konsistensi versi satu sumber, lisensi proprietary, artefak deploy."""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class TestVersioningLicenseDeploy(unittest.TestCase):
    def test_versi_satu_sumber(self):
        import verity
        import verity_finance
        import verity_gateway
        import verity_inventory

        self.assertEqual(verity_finance.__version__, verity.__version__)
        self.assertEqual(verity_inventory.__version__, verity.__version__)
        self.assertEqual(verity_gateway.__version__, verity.__version__)
        pyproject = (ROOT / "pyproject.toml").read_text()
        self.assertIn('dynamic = ["version"]', pyproject)
        self.assertIn('version = {attr = "verity.__version__"}', pyproject)
        self.assertNotRegex(pyproject, r'(?m)^version = "')

    def test_tidak_ada_versi_hardcode_bertentangan_di_src(self):
        import verity

        offenders = []
        for f in (ROOT / "src").rglob("*.py"):
            for m in re.finditer(r'"(\d+\.\d+\.\d+)"', f.read_text()):
                if m.group(1) != verity.__version__:
                    offenders.append(f"{f.relative_to(ROOT)}: {m.group(1)}")
        self.assertEqual(offenders, [])

    def test_lisensi_proprietary(self):
        license_text = (ROOT / "LICENSE").read_text()
        self.assertIn("StrategyG", license_text)
        self.assertIn("Semua hak dilindungi", license_text)
        self.assertIn("izin tertulis", license_text)
        pyproject = (ROOT / "pyproject.toml").read_text()
        self.assertIn('license = {text = "Proprietary"}', pyproject)
        self.assertIn("[LICENSE](LICENSE)", (ROOT / "README.md").read_text())

    def test_artefak_deploy_mcp(self):
        dockerfile = (ROOT / "Dockerfile").read_text()
        self.assertIn("USER verity", dockerfile)
        self.assertIn("/healthz", dockerfile)
        self.assertIn("docker-entrypoint.sh", dockerfile)
        entrypoint = (ROOT / "docker-entrypoint.sh").read_text()
        for pillar in ("marketplace", "finance", "inventory", "rest"):
            self.assertIn(pillar, entrypoint)
        self.assertIn("--transport streamable-http", entrypoint)
        compose = (ROOT / "docker-compose.yml").read_text()
        for svc in ("marketplace:", "finance:", "inventory:"):
            self.assertIn(svc, compose)
        self.assertIn("VERITY_API_KEYS_JSON: ${VERITY_API_KEYS_JSON:?", compose)
        # Tidak ada kredensial demo/contoh yang bisa dipakai.
        for bad in ("VERITY_DEMO", "change_me", "prod_secure_password",
                    "verity_dev_demo_key"):
            self.assertNotIn(bad, compose)
        self.assertTrue((ROOT / ".dockerignore").exists())


if __name__ == "__main__":
    unittest.main()
