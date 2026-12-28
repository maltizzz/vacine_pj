"""Scanner tests. Standard library only:  python3 -m unittest discover -s functions/tests -p 'test_*.py'"""
import json
import shutil
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vacine import core, demo, engine, fixes, repo, tree  # noqa: E402
from vacine.server import serve  # noqa: E402


def level(findings):
    return core.worst(f.level for f in findings)


class DemoProject(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = demo.make()
        cls.tree = tree.scan(cls.root)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.root.parent, ignore_errors=True)

    def test_committed_secrets_are_red_and_masked(self):
        findings = repo.secrets(self.tree)
        self.assertEqual(level(findings), core.RED)
        text = json.dumps([f.to_json() for f in findings])
        self.assertIn("app.py:6", text)
        self.assertNotIn("Q3VACINEDEMO7XYZ", text, "a secret value was shown in full")

    def test_untracked_env_offers_gitignore_fix(self):
        fix = next(f.fix for f in repo.secrets(self.tree) if f.fix)
        self.assertEqual((fix["kind"], fix["line"]), ("append_line", ".env"))

    def test_supply_chain(self):
        titles = " | ".join(f.title for f in repo.supply_chain(self.tree))
        for expected in ("install script downloads", "pull-request code", "attacker-controlled text",
                         "without a lockfile", "not pinned to a commit", "extra or unencrypted index"):
            self.assertIn(expected, titles)

    def test_insecure_code_is_yellow_not_red(self):
        findings = repo.insecure_code(self.tree)
        self.assertEqual(level(findings), core.YELLOW)
        self.assertGreaterEqual(len(findings), 7)

    def test_ai_agents(self):
        titles = " | ".join(f.title for f in repo.ai_agents(self.tree) if f.level == core.RED)
        for expected in ("unencrypted http", "literal secret is committed", "act without asking", "Invisible"):
            self.assertIn(expected, titles)

    def test_web_skimming(self):
        self.assertEqual(level(repo.web_skimming(self.tree)), core.RED)

    def test_every_shared_rule_fires_on_the_demo(self):
        silent = [r.id for r in tree.RULES if not self.tree.code.get(r.id)]
        self.assertEqual(silent, [], "the demo project has no example for these rules")

    def test_new_cases(self):
        lights = {c: level(engine.CHECKS[c](self.tree))
                  for c in ("access-control", "auth-tokens", "ai-apps", "cloud-containers", "debug-surfaces")}
        self.assertEqual(lights, {"access-control": core.YELLOW, "auth-tokens": core.RED, "ai-apps": core.RED,
                                  "cloud-containers": core.RED, "debug-surfaces": core.RED})
        reds = " | ".join(f.title for c in lights for f in engine.CHECKS[c](self.tree) if f.level == core.RED)
        for expected in ("alg: none", "guessable secret", "privileged", "Docker socket", "cluster-admin",
                         "open to the whole internet", "Default password", "built into the page"):
            self.assertIn(expected, reds)

    def test_one_line_is_one_place(self):
        socket = next(f for f in engine.CHECKS["cloud-containers"](self.tree) if "Docker socket" in f.title)
        self.assertEqual(len(socket.evidence), len(set(socket.evidence)))


class CleanProject(unittest.TestCase):
    def test_clean_folder_is_green(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "main.py").write_text("import json\nprint(json.dumps({'ok': True}))\n")
            (root / "config.py").write_text("API_KEY = os.environ['API_KEY']\nLOWER_BOUND_KEY = 'lower-bound-supply-price'\n")
            (root / "index.html").write_text("<script src='/app.js'></script>")
            t = tree.scan(root)
            self.assertEqual(level(repo.secrets(t)), core.GREEN)
            self.assertEqual(level(repo.insecure_code(t)), core.GREEN)
            self.assertEqual(level(repo.web_skimming(t)), core.GREEN)

    def test_hardened_configuration_is_green(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "Dockerfile").write_text("FROM python:3.12-slim\nRUN pip install flask==3.0.0\nUSER app\n")
            (root / "docker-compose.yml").write_text(
                'services:\n  db:\n    image: postgres:16\n    ports:\n      - "127.0.0.1:5432:5432"\n'
                "    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD}\n")
            (root / "pod.yaml").write_text(
                "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      securityContext:\n"
                "        allowPrivilegeEscalation: false\n        capabilities:\n          drop:\n            - ALL\n")
            (root / "auth.py").write_text("import jwt\n\ndef who(token, key):\n    return jwt.decode(token, key, algorithms=['RS256'])\n")
            t = tree.scan(root)
            for case in ("access-control", "auth-tokens", "ai-apps", "cloud-containers", "debug-surfaces"):
                self.assertEqual(level(engine.CHECKS[case](t)), core.GREEN, case)

    def test_folder_without_container_files_is_not_checked(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "notes.md").write_text("# notes\n")
            self.assertEqual(level(engine.CHECKS["cloud-containers"](tree.scan(Path(d)))), core.SKIP)


class SecretRules(unittest.TestCase):
    def test_placeholders_and_examples_are_ignored(self):
        text = 'password = "your-password-here"\ntoken = "${GITHUB_TOKEN}"\nkey = "AKIAIOSFODNN7EXAMPLE"\n'
        self.assertEqual(core.find_secrets(text), [])

    def test_unpinned_mcp_launchers(self):
        self.assertEqual(repo._unpinned("npx", ["-y", "some-server"]), "some-server")
        self.assertEqual(repo._unpinned("npx", ["-y", "@scope/server@latest"]), "@scope/server@latest")
        self.assertIsNone(repo._unpinned("npx", ["-y", "@scope/server@1.4.2"]))
        self.assertIsNone(repo._unpinned("uvx", ["tool==0.3.1"]))
        self.assertIsNone(repo._unpinned("node", ["server.js"]))


class Fixes(unittest.TestCase):
    def test_refuses_anything_outside_its_four_actions(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d)
            self.assertFalse(fixes.apply({"kind": "chmod", "path": "/etc/hosts", "mode": 0o600}, target)[0])
            self.assertFalse(fixes.apply({"kind": "chmod", "path": str(core.HOME), "mode": 0o777}, target)[0])
            self.assertFalse(fixes.apply({"kind": "append_line", "path": str(target / "run.sh"), "line": "rm -rf ~"}, target)[0])
            self.assertFalse(fixes.apply({"kind": "append_line", "path": str(target / ".gitignore"), "line": "a\nb"}, target)[0])
            self.assertFalse(fixes.apply({"kind": "open_url", "url": "https://example.com"}, target)[0])
            self.assertFalse(fixes.apply({"kind": "shell", "cmd": "id"}, target)[0])

    def test_gitignore_append_is_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d).resolve()
            fix = {"kind": "append_line", "path": str(target / ".gitignore"), "line": ".env"}
            self.assertTrue(fixes.apply(fix, target)[0])
            self.assertTrue(fixes.apply(fix, target)[0])
            self.assertEqual((target / ".gitignore").read_text(), ".env\n")


class Server(unittest.TestCase):
    def test_api_needs_token_and_local_host_header(self):
        httpd, url = serve(None, scan_now=False)
        import threading
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base, token = url.split("#t=")

        def status(path, headers=None, data=None):
            try:
                return urllib.request.urlopen(urllib.request.Request(base + path, data=data, headers=headers or {}), timeout=5).status
            except urllib.error.HTTPError as e:
                return e.code
        try:
            self.assertEqual(status("api/state"), 403)
            self.assertEqual(status("api/state", {"X-Vacine-Token": "wrong"}), 403)
            self.assertEqual(status("api/state", {"X-Vacine-Token": token, "Host": "attacker.example"}), 403)
            self.assertEqual(status("api/fix", {"Content-Type": "application/json"}, b'{"id":"x"}'), 403)
            self.assertEqual(status("api/state", {"X-Vacine-Token": token}), 200)
            self.assertEqual(status("cases/..%2f..%2fREADME.md"), 404)
        finally:
            httpd.shutdown()
            httpd.server_close()


class SharedRules(unittest.TestCase):
    def test_the_web_page_has_the_same_rules(self):
        rules = json.loads(tree.RULES_PATH.read_text(encoding="utf-8"))
        page = (core.ROOT / "main" / "web" / "rules.js").read_text(encoding="utf-8")
        shipped = json.loads(page[page.index("{"):page.rindex("}") + 1])
        self.assertEqual(shipped["rules"], rules["rules"], "run functions/tools/build_docs.py after editing data/cases/rules.json")

    def test_every_rule_belongs_to_a_case_of_the_catalog(self):
        ids = {c["id"] for c in engine.catalog()}
        self.assertEqual({r.case for r in tree.RULES} - ids, set())


class Catalog(unittest.TestCase):
    def test_every_case_has_a_check_and_sources(self):
        for case in engine.catalog():
            self.assertIn(case["id"], engine.CHECKS)
            self.assertTrue(case["risk_types"] and case["root_causes"] and case["solutions"] and case["sources"])


if __name__ == "__main__":
    unittest.main()
