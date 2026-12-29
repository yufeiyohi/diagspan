import importlib.util, json, re, subprocess, sys, tempfile, unittest
from pathlib import Path

RELEASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = RELEASE_DIR.parents[2]
POLICY_SCRIPT, POLICY_JSON, RENDER_SCRIPT = RELEASE_DIR / "policy.py", RELEASE_DIR / "upgrade-policy.json", RELEASE_DIR / "render_notes.mjs"
PKG_JSON, RELEASE_NOTES_TS, WORKFLOW_PATH = REPO_ROOT / "web/central/package.json", REPO_ROOT / "web/central/src/releaseNotes.ts", REPO_ROOT / ".github/workflows/central-release.yml"
DIGEST_PLACEHOLDER, SAMPLE_COMMIT, SAMPLE_DIGEST = "__DIAGSPAN_IMAGE_DIGEST__", "a" * 40, "sha256:" + "b" * 64

def _load_policy_module():
    spec = importlib.util.spec_from_file_location("central_release_policy", POLICY_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def _load_real_notes() -> list[dict]:
    code = f"import {{releaseNotes}} from {json.dumps(RELEASE_NOTES_TS.as_uri())}; console.log(JSON.stringify(releaseNotes));"
    return json.loads(subprocess.check_output(["node", "--experimental-strip-types", "--input-type=module", "-e", code], cwd=str(REPO_ROOT), text=True))

def _run_render_notes(version: str, from_version: str, **opts) -> subprocess.CompletedProcess[str]:
    cmd = ["node", "--experimental-strip-types", str(RENDER_SCRIPT), "--version", version, "--from-version", from_version, "--commit", SAMPLE_COMMIT]
    for key, val in opts.items():
        cmd.extend([f"--{key.replace('_', '-')}", str(val)])
    return subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)

def _write_notes_fixture(tmp_dir: Path, entries: object) -> Path:
    (tmp_dir / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
    (p := tmp_dir / "releaseNotes.ts").write_text(f"export const releaseNotes = {json.dumps(entries)};\n", encoding="utf-8")
    return p


class UpgradePolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy_mod = _load_policy_module()
        self.version = json.loads(PKG_JSON.read_text(encoding="utf-8"))["version"]
        self.next_ver = f"0.3.{int(self.version.split('.')[2]) + 1}"

    def test_real_policy_and_cli_for_current_version(self) -> None:
        policy = self.policy_mod.load_upgrade_policy(self.version, POLICY_JSON)
        self.assertEqual(policy["version"], self.version)
        self.assertIs(policy["rollback_compatible"], True)
        self.assertRegex(policy["from"], r"^0\.3\.(?:0|[1-9][0-9]*)$")
        self.assertLess(int(policy["from"].split(".")[2]), int(self.version.split(".")[2]))
        cli = lambda v: subprocess.run([sys.executable, "-B", str(POLICY_SCRIPT), "--version", v], cwd=str(REPO_ROOT), capture_output=True, text=True, check=False)
        ok, bad = cli(self.version), cli(self.next_ver)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout), policy)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn(self.next_ver, bad.stderr)

    def test_rejects_bad_targets_and_invalid_synthetic_policies(self) -> None:
        policy = self.policy_mod.load_upgrade_policy(self.version, POLICY_JSON)
        for bad in (policy["from"], self.next_ver, "0.4.0", "0.2.0", f"v{self.version}", "0.3.01", f"{self.version}-beta.1", f"{self.version}+1", ""):
            with self.subTest(target=bad), self.assertRaises(self.policy_mod.PolicyError):
                self.policy_mod.load_upgrade_policy(bad, POLICY_JSON)
        p = {"version": "0.3.2", "from": "0.3.1", "rollback_compatible": True}
        invalid = [
            ("missing_rb", "0.3.2", {"version": "0.3.2", "from": "0.3.1"}), ("stale", "0.3.3", p),
            ("unreleasable", "0.3.0", {**p, "version": "0.3.0", "from": "0.2.9"}), ("non_obj", "0.3.2", ["0.3.1", "0.3.2"]),
            ("extra", "0.3.2", {**p, "rollbackCompatible": True}), ("num_desc", "0.3.9", {**p, "version": "0.3.9", "from": "0.3.10"}),
            *((f"rb_{i}", "0.3.2", {**p, "rollback_compatible": v}) for i, v in enumerate((False, "true", 1, None))),
            *((f"from_{i}", "0.3.2", {**p, "from": v}) for i, v in enumerate(("0.3.2", "0.3.3", "0.2.0", "0.3.01", "v0.3.1"))),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            with self.assertRaises(self.policy_mod.PolicyError):
                self.policy_mod.load_upgrade_policy(self.version, d / "missing.json")
            for name, target, payload in invalid:
                (fp := d / f"{name}.json").write_text(json.dumps(payload), encoding="utf-8")
                with self.subTest(case=name), self.assertRaises(self.policy_mod.PolicyError):
                    self.policy_mod.load_upgrade_policy(target, fp)
            (ok := d / "ok.json").write_text(json.dumps({"version": "0.3.10", "from": "0.3.9", "rollback_compatible": True}), encoding="utf-8")
            self.assertEqual(self.policy_mod.load_upgrade_policy("0.3.10", ok)["from"], "0.3.9")


class ReleaseNotesTests(unittest.TestCase):
    def test_renders_current_real_ts_bilingual_and_pinned_links(self) -> None:
        ver = json.loads(PKG_JSON.read_text(encoding="utf-8"))["version"]
        from_ver, notes = _load_policy_module().load_upgrade_policy(ver, POLICY_JSON)["from"], _load_real_notes()
        current = next(e for e in notes if e["version"] == ver and e["platform"] == "Central")
        win_ver = next(e["version"] for e in notes if e["platform"] == "Windows" and not e["prerelease"])
        with tempfile.TemporaryDirectory() as tmp:
            proc = _run_render_notes(ver, from_ver, output=(out := Path(tmp) / "release-notes.template.md"))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            template = out.read_text(encoding="utf-8")
        self.assertIn(DIGEST_PLACEHOLDER, template)
        rendered = template.replace(DIGEST_PLACEHOLDER, SAMPLE_DIGEST)
        dl, win_dl = f"https://github.com/yufeiyohi/diagspan/releases/download/v{ver}", f"https://github.com/yufeiyohi/diagspan/releases/download/v{win_ver}"
        self.assertTrue(current["changes"])
        cur_texts = {c[k] for c in current["changes"] for k in ("zh", "en")}
        for token in (
            f"yufeiyohi/diagspan-central:{ver}", f"yufeiyohi/diagspan-central@{SAMPLE_DIGEST}", SAMPLE_COMMIT, current["date"], from_ver,
            f"blob/v{ver}/deploy/central/", f"{dl}/DiagSpan-Central-{ver}-compose.tar.gz", f"{dl}/SHA256SUMS.txt",
            f"{dl}/diagspan-update-{ver}.run", f"{dl}/diagspan-update-{ver}.run.sha256", f"{win_dl}/DiagSpan.Client.exe", f"{win_dl}/DiagSpan.Server.exe", *cur_texts,
        ):
            self.assertIn(token, rendered)
        other_zh = next(c["zh"] for e in notes if e["version"] != ver for c in e["changes"] if c["zh"] not in cur_texts)
        for forbidden in (DIGEST_PLACEHOLDER, "blob/main/deploy/central/", "releases/latest/download", other_zh):
            self.assertNotIn(forbidden, rendered)

    def test_negative_cases_and_literal_tokens(self) -> None:
        pre_ver = next(e["version"] for e in _load_real_notes() if e["platform"] == "Central" and e["prerelease"])
        self.assertNotEqual(_run_render_notes(pre_ver, pre_ver).returncode, 0)
        self.assertNotEqual(_run_render_notes("0.3.999", "0.3.1").returncode, 0)
        base = {"version": "0.3.2", "date": "2026-12-30", "platform": "Central", "prerelease": False, "changes": [{"kind": "fixed", "zh": "修复", "en": "Fix"}]}
        bad_cases = [
            ("prerelease", [{**base, "prerelease": True}]), ("platform", [{**base, "platform": "Windows"}]),
            ("duplicate", [base, base]), ("missing", [{**base, "version": "0.3.1"}]), ("empty_changes", [{**base, "changes": []}]),
            ("incomplete", [{**base, "changes": [{"kind": "fixed", "zh": "仅中文"}]}]),
            ("placeholder", [{**base, "changes": [{"kind": "fixed", "zh": f"x {DIGEST_PLACEHOLDER}", "en": "x"}]}]),
        ]
        tok = "$(touch pwn) `id` ${GH_TOKEN} {0} %s @/etc/passwd"
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name, entries in bad_cases:
                with self.subTest(case=name):
                    self.assertNotEqual(_run_render_notes("0.3.2", "0.3.1", notes_source=_write_notes_fixture(d, entries)).returncode, 0)
            lit = _write_notes_fixture(d, [{**base, "changes": [{"kind": "fixed", "zh": f"中文 {tok}", "en": f"EN {tok}"}]}])
            proc = _run_render_notes("0.3.2", "0.3.1", digest=SAMPLE_DIGEST, notes_source=lit)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(f"中文 {tok}" in proc.stdout and f"EN {tok}" in proc.stdout)


class CentralReleaseWorkflowTests(unittest.TestCase):
    def test_workflow_safety_invariants(self) -> None:
        text = WORKFLOW_PATH.read_text(encoding="utf-8")
        b_i, p_i = text.index("\n  build:\n"), text.index("\n  publish:\n")
        self.assertLess(b_i, p_i)
        header, build_job, publish_job = text[:b_i], text[b_i:p_i], text[p_i:]
        self.assertRegex(header, r"tags:[\s\S]*v0\.3\.\*")
        self.assertRegex(header, r"(?m)^permissions:\n  contents: read$")
        uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", text, re.M)
        self.assertTrue(len(uses) >= 6 and all(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}", r) for r in uses))
        for item in ("deploy/central/pilot", "deploy/central/hub/test_package.sh", "deploy/central/update", "deploy/central/release", "policy.py", "package.py", "render_notes.mjs"):
            self.assertIn(item, build_job)
        self.assertNotIn("if: github.ref_type == 'tag'", build_job)
        self.assertRegex(publish_job, r"(?m)^\s+needs:\s*(build\b|\n\s*-\s*build\b)")
        self.assertRegex(publish_job, r"environment:\s*(central-dockerhub\b|\n\s+name:\s*central-dockerhub\b)")
        for guard in ("github.event_name == 'push'", "!github.event.deleted", "github.repository == 'yufeiyohi/diagspan'", "github.ref_type == 'tag'",
                      "startsWith(github.ref, 'refs/tags/v0.3.')", "contents: write", "cancel-in-progress: false", "/releases/latest",
                      "DiagSpan-Central-", "SHA256SUMS.txt", "diagspan-update-", ".run.sha256"):
            self.assertIn(guard, publish_job)
        for forbidden in ("actions/checkout", "deploy/central/", "policy.py", "package.py", "render_notes.mjs", "eval ", "source "):
            self.assertNotIn(forbidden, publish_job)
        self.assertNotRegex(publish_job, r'(?i)(--prerelease|["\']?prerelease["\']?\s*[:=]\s*true\b)')
        self.assertIn("DOCKERHUB_TOKEN", publish_job[:publish_job.index("docker push ")])


if __name__ == "__main__":
    unittest.main()
