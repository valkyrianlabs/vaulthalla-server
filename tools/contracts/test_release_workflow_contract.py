"""Contract: the release workflow is a thin vl-release transaction with the safety properties releases rely on.

Release semantics live in `vlr` (release.toml); the workflow provides triggers, runners, credentials and ordering.
Parsed as text (no YAML dependency): jobs are the `  <name>:` blocks under `jobs:`.
"""

from __future__ import annotations

from pathlib import Path
import re
import tomllib
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
DISPATCH_REF = "${{ github.event.inputs.ref || github.ref }}"
# Every CI step runs in the disposable CI container (ci/run-ci, ci/Containerfile) on the VPS runner, never on the host.
CONTAINER_SHELL = "bash ./ci/run-ci bash -euo pipefail {0}"
VPS_RUNNER = "[self-hosted, Linux, X64, vps-ci]"
# The home server's runners, by their own label: CI_HEAVY_LABEL can fail heavy jobs over to the VPS, never signing.
HOME_RUNNER = "[self-hosted, Linux, X64, ci-heavy]"


def _read(relative: str) -> str:
    return (REPO_ROOT / relative).read_text(encoding="utf-8")


def _jobs(workflow: str) -> dict[str, str]:
    body = workflow.split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([a-z0-9-]+):\n", body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def _code(text: str) -> str:
    """The text without its comment lines."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _needs(job: str) -> set[str]:
    match = re.search(r"(?m)^    needs:(?: (\S+)\n|\n((?:      - \S+\n)+))", job)
    if not match:
        return set()
    if match.group(1):
        return {match.group(1)}
    return {line.strip()[2:] for line in match.group(2).splitlines()}


# The macOS package (tools/macos/pkg) builds on a Mac, outside the VPS container by necessity; its publication runs on
# the VPS runner in the CI container (to Apthalla with the host's network, to reach it on its loopback). All three
# jobs are off the APT critical path.
MACOS_BUILD_JOB = "macos-package"
MACOS_PATH = {MACOS_BUILD_JOB, "macos-publish", "macos-publish-pkg"}
# The signing job runs on the home server's runners in the CI container, in the environment `release`: the only holder of the
# release-signing key (vlr help signing).
SIGN_JOB = "sign"
# vl-release v0.8.0 (vlr sign), the version release.toml requires at least.
VL_RELEASE_COMMIT = "d0cff148c21df3733263f1be3e655cc79b08905c"
# Files pass between jobs as Actions cache entries of the run, never as workflow artifacts (which GitHub refuses
# while the organization's account is locked for billing): saved under the run and its attempt, found by the run.
RUN_ID = "${{ github.run_id }}"
RUN_KEY = RUN_ID + "-${{ github.run_attempt }}"
CACHE_ACTION = "0057852bfaa89a56745cba8c7296529d2fc39830 # v4.3.0"


class ReleaseWorkflowContractTests(unittest.TestCase):
    workflow = _read(".github/workflows/release.yml")
    jobs = _jobs(workflow)

    def test_tag_pushes_and_dispatch_start_it(self) -> None:
        self.assertRegex(self.workflow, r"push:\n    tags:\n      - \"v\*\"")
        self.assertIn("workflow_dispatch:", self.workflow)

    def test_release_semantics_are_vl_release_commands(self) -> None:
        self.assertNotIn("tools.release", self.workflow)
        self.assertNotIn("OPENAI", self.workflow)
        artifacts = self.jobs["release-artifacts"]
        order = [artifacts.index(cmd) for cmd in ("vlr prepare --record", "vlr build-deb", "vlr checksums",
                                                  "vlr validate-artifacts")]
        self.assertEqual(order, sorted(order), "prepare, then build, then checksums, then validate")
        self.assertIn("vlr check --release --tag", self.jobs["release-check"])

    def test_artifacts_build_only_after_every_verification(self) -> None:
        self.assertEqual(
            _needs(self.jobs["release-artifacts"]),
            {"release-check", "contracts-verify", "web-verify", "docs-validate"},
        )

    def test_release_builds_once_at_o3_and_never_reruns_the_test_suite(self) -> None:
        # The required PR gate compiles and runs the C++ suite at -O0; a release builds the -O3 package once and
        # validates it. No core-verify job, no second meson build, no meson test.
        self.assertNotIn("core-verify", self.jobs)
        for name, job in self.jobs.items():
            self.assertNotRegex(job, r"uses: \./\.github/actions/(?:build|test)\s*\n", name)
            self.assertNotIn("meson test", job, name)
        artifacts = self.jobs["release-artifacts"]
        self.assertLess(artifacts.index("vlr build-deb"),
                        artifacts.index("python3 tools/dev/check_build_flags.py release/build-deb.log"))

    def test_pr_gate_builds_at_o0_with_werror_and_runs_the_suite(self) -> None:
        action = _read(".github/actions/build/action.yml")
        self.assertRegex(action, r"build_type:\n(?:.*\n)*?    default: debug\n")
        self.assertIn("--buildtype=${{ inputs.build_type }} -Dwerror=true -Dbuild_unit_tests=true", action)
        runner = _read(".github/actions/runner/action.yml")
        self.assertRegex(runner, r"uses: \./\.github/actions/build\n\s+with:\n\s+build_type: debug")
        # The suite runs through tools/dev/ci-test.sh: vh_unit_tests in parallel gtest shards beside the other meson tests.
        self.assertIn("tools/dev/ci-test.sh build", _read(".github/actions/test/action.yml"))
        sharded = _read("tools/dev/ci-test.sh")
        self.assertIn("GTEST_TOTAL_SHARDS", sharded)
        self.assertIn("meson test", sharded)
        self.assertNotIn("--no-suite", sharded)
        self.assertIn("test: 'true'", _read(".github/workflows/build_and_test.yml"))

    def test_pr_gate_compiles_what_changed_with_the_flags_of_the_package(self) -> None:
        # v1.41.0 and the state of main on 2026-12-26 could not be packaged: GCC gives some warnings only at -O3.
        # test_debian_rules_contract.py keeps the script's flags equal to debian/rules.
        linux = _read(".github/workflows/build_and_test.yml").split("\n  linux:\n", 1)[1].split("\n  macos:\n", 1)[0]
        self.assertIn("run: bash tools/dev/release-compile.sh --changed HEAD^1", linux)
        self.assertRegex(linux, r"uses: actions/checkout@v4\n\s+with:\n\s+fetch-depth: 2\n")

    def test_publication_order_and_finalize_last(self) -> None:
        self.assertEqual(_needs(self.jobs["publish-debian"]), {"release-check", "release-artifacts", SIGN_JOB})
        self.assertEqual(_needs(self.jobs["github-release"]), {"release-check", "publish-debian", "sign"})
        self.assertEqual(_needs(self.jobs["finalize"]),
                         {"release-check", "publish-debian", "github-release", "macos-publish", "macos-publish-pkg"})
        for job in ("macos-publish", "macos-publish-pkg"):
            self.assertIn(f"needs.{job}.result == 'success'", self.jobs["finalize"])
        finalize = self.jobs["finalize"]
        self.assertIn("needs.publish-debian.result == 'success'", finalize)
        self.assertIn("needs.github-release.result == 'success'", finalize)
        self.assertIn("vlr finalize --record release/meta/prepare.json", finalize)

    def test_github_release_job_has_the_github_cli(self) -> None:
        # vlr github-release shells out to gh; the self-hosted runner host has none (v1.8.0's first run failed there).
        # The job runs in the CI container, whose image installs gh (with vl-release and pmdocs).
        self.assertIn(f"shell: {CONTAINER_SHELL}", self.jobs["github-release"])
        image = _read("ci/Containerfile")
        for package in ("gh", "vl-release", "pmdocs", "shellcheck"):
            self.assertRegex(image, rf"(?m)^\s+.*\b{re.escape(package)}\b", package)

    def test_every_release_job_runs_on_our_runners_in_the_ci_container(self) -> None:
        for name, job in self.jobs.items():
            if name in {MACOS_BUILD_JOB, "release-artifacts"}:
                continue
            runner = HOME_RUNNER if name == SIGN_JOB else VPS_RUNNER
            with self.subTest(job=name):
                self.assertIn(f"runs-on: {runner}\n    defaults:\n      run:\n        shell: {CONTAINER_SHELL}\n", job)
                self.assertNotRegex(job, r"(?m)^\s+shell: (?!bash \./ci/run-ci )")
                self.assertNotIn("sudo", _code(job))

    def test_the_package_build_runs_on_the_heavy_runner_sized_to_its_memory(self) -> None:
        job = self.jobs["release-artifacts"]
        self.assertIn("vars.CI_HEAVY_LABEL || 'ci-heavy'", job)
        self.assertIn(f"shell: {CONTAINER_SHELL}", job)
        # dh's default is one job per CPU; the -O3 build must use the job count ci/run-ci sized from the memory cap.
        self.assertIn('DEB_BUILD_OPTIONS="parallel=${VH_BUILD_JOBS}', job)

    def test_ci_image_carries_every_build_dependency(self) -> None:
        # vlr build-deb runs dpkg-checkbuilddeps in the CI container: a Build-Depends missing from the image fails
        # the release (the helper packages' libraries were missing on the old runner).
        control = _read("debian/control")
        block = re.search(r"(?ms)^Build-Depends:\n(.*?)^\S", control).group(1)
        names = {re.split(r"[\s(<]", line.strip().rstrip(","))[0] for line in block.splitlines() if line.strip()}
        image = _read("ci/Containerfile")
        self.assertIn("build-essential", image)
        for name in sorted(names - {"debhelper-compat"}):
            with self.subTest(package=name):
                self.assertRegex(image, rf"(?m)^\s+.*(?<![\w.+-]){re.escape(name)}(?![\w.+-])")
        self.assertIn("debhelper", image)

    def test_ci_and_its_composite_actions_run_in_the_ci_container(self) -> None:
        ci = _read(".github/workflows/build_and_test.yml")
        # build, web and tooling (the fuzz-target build lives in tooling: the vps-ci pool has three runners)
        self.assertEqual(ci.count(f"shell: {CONTAINER_SHELL}"), 3)
        # The gate takes the container too, except for a fork's pull request (its shell is an expression).
        self.assertEqual(ci.count(f"|| '{CONTAINER_SHELL}' }}}}"), 1)
        # gate, build (the required check: no checkout, no repository code), web and tooling
        self.assertEqual(ci.count('"self-hosted","Linux","X64","vps-ci"'), 4)
        # The compile-heavy build job runs on the ci-heavy VM runners; CI_HEAVY_LABEL=vps-ci fails it over to the VPS.
        self.assertEqual(ci.count("vars.CI_HEAVY_LABEL || 'ci-heavy'"), 1)
        self.assertNotIn("sudo", _code(ci))
        for action in ("build", "test", "setup_web", "build_web", "test_web", "sync_web_icons"):
            text = _read(f".github/actions/{action}/action.yml")
            with self.subTest(action=action):
                shells = re.findall(r"(?m)^\s+shell: (.+)$", text)
                self.assertTrue(shells or "uses: ./.github/actions/" in text)
                self.assertEqual(set(shells) - {CONTAINER_SHELL}, set())

    def test_docs_failure_cannot_block_or_fail_the_release_record(self) -> None:
        self.assertNotIn("docs-publish", _needs(self.jobs["finalize"]))
        self.assertNotIn("finalize", _needs(self.jobs["docs-publish"]))

    def test_publish_is_idempotent_verified_and_serialized_across_tags(self) -> None:
        publish = self.jobs["publish-debian"]
        self.assertIn("vlr publish-deb --require-enabled", publish)
        self.assertIn("vlr checksums --verify", publish)
        self.assertRegex(publish, r"concurrency:\n      group: valkyrianlabs-apt-publish\n      cancel-in-progress: false")
        self.assertIn("environment: Production", publish)

    def test_every_job_has_a_timeout(self) -> None:
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                self.assertRegex(job, r"(?m)^    timeout-minutes: \d+$")

    def test_secrets_are_step_scoped(self) -> None:
        workflow_env = self.workflow.split("\njobs:\n", 1)[0]
        self.assertNotIn("secrets.", workflow_env)
        for name, job in self.jobs.items():
            for match in re.finditer(r"secrets\.", job):
                line_start = job.rfind("\n", 0, match.start()) + 1
                indent = len(job[line_start:]) - len(job[line_start:].lstrip())
                with self.subTest(job=name):
                    self.assertGreaterEqual(indent, 10, "secrets belong in a step's env, not the job's")

    def test_only_the_pkg_publication_leaves_the_isolated_container_network(self) -> None:
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                if name == "macos-publish-pkg":
                    self.assertIn("      CI_NETWORK: host\n", job)
                    self.assertIn("environment: Production", job)
                else:
                    self.assertNotIn("CI_NETWORK", job)

    def test_the_pkg_publication_goes_to_apthalla(self) -> None:
        job = self.jobs["macos-publish-pkg"]
        self.assertIn("PKG_REPO_URL: http://127.0.0.1:8090/repository/valkyrian-raw\n", job)
        self.assertIn("run: bash tools/macos/pkg/publish-pkg.sh pkg\n", job)
        self.assertIn("RELEASE_PUBLISH_MODE: ${{ vars.RELEASE_PUBLISH_MODE || 'disabled' }}", job)
        script = _read("tools/macos/pkg/publish-pkg.sh")
        self.assertIn('-H "X-Checksum-SHA256: $sum"', script)
        self.assertIn("--netrc-file", script)
        self.assertIn("reads back different bytes", script)

    def test_least_privilege_writes(self) -> None:
        self.assertRegex(self.workflow, r"(?m)^permissions:\n  contents: read$")
        writers = {name for name, job in self.jobs.items() if "contents: write" in job}
        self.assertEqual(writers, {"github-release", "finalize", "macos-publish"})

    def test_macos_package_jobs_never_gate_the_apt_release(self) -> None:
        # The macOS package builds on Apple Silicon (the self-hosted Tart VMs, or GitHub-hosted xcode-27 when CI_MACOS_RUNNER
        # is unset) and publishes only after the GitHub release exists.
        # Nothing on the publication path waits for it (APT, the GitHub release, docs), so a macOS failure can't fail or
        # hold a live APT release. Only finalize waits: the release is recorded on main once every channel published.
        self.assertIn("""runs-on: ${{ fromJSON(vars.CI_MACOS_RUNNER || '"xcode-27"') }}""", self.jobs["macos-package"])
        publish = self.jobs["macos-publish"]
        self.assertIn("needs.github-release.result == 'success'", publish)
        self.assertIn("needs.macos-package.result == 'success'", publish)
        for name, job in self.jobs.items():
            if name in MACOS_PATH or name == "finalize":
                continue
            with self.subTest(job=name):
                for macos in MACOS_PATH:
                    self.assertNotRegex(job, rf"(?m)^\s+(needs: |- ){macos}$")

    def test_every_checkout_honors_the_dispatch_ref(self) -> None:
        # Every checkout of this repository; the only other checkout is the signing job's pinned vl-release.
        checkouts = re.findall(r"uses: actions/checkout@\S+(?: # \S+)?\n        with:\n          ref: (.+)\n", self.workflow)
        self.assertEqual(len(checkouts), self.workflow.count("uses: actions/checkout@") - 1)
        self.assertTrue(all(ref == DISPATCH_REF for ref in checkouts))
        self.assertEqual(self.workflow.count("repository: valkyrianlabs/vl-release"), 1)

    def test_sign_job_alone_holds_the_signing_key_in_one_step_in_the_ci_container(self) -> None:
        sign = self.jobs[SIGN_JOB]
        self.assertIn(f"runs-on: {HOME_RUNNER}\n    defaults:\n      run:\n        shell: {CONTAINER_SHELL}\n", sign)
        # No job of the release needs a GitHub-hosted Linux runner.
        self.assertNotRegex(self.workflow, r"runs-on: ubuntu-")
        self.assertIn("environment: release\n", sign)
        self.assertRegex(sign, r"(?m)^    permissions:\n      contents: read\n")
        self.assertEqual(_needs(sign), {"release-check", "release-artifacts"})
        self.assertIn("needs.release-check.outputs.publish_required == 'true'", sign)
        self.assertIn("needs.release-check.outputs.signing == 'true'", sign)
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                self.assertEqual("RELEASE_SIGNING_KEY" in job, name == SIGN_JOB)
                self.assertEqual("environment: release" in job, name == SIGN_JOB)
        # The key reaches the one vlr sign step, which runs vl-release pinned by commit, on the system Python.
        step = re.search(r"(?ms)^      - name: Sign SHA256SUMS\n(.*?)(?=^      - |\Z)", sign).group(1)
        self.assertIn("RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}", step)
        self.assertIn("RELEASE_SIGNING_KEY_PASSWORD: ${{ secrets.RELEASE_SIGNING_KEY_PASSWORD }}", step)
        # Inside the work tree: the container sees nothing beside it.
        self.assertIn("run: /usr/bin/python3 .vl-release/bin/vlr sign\n", step)
        self.assertIn("          path: .vl-release\n", sign)
        self.assertNotIn("working-directory", sign)
        self.assertEqual(sign.count("secrets."), 2)
        self.assertIn(f"repository: valkyrianlabs/vl-release\n          ref: {VL_RELEASE_COMMIT} # v0.8.0\n", sign)
        # The CI image carries the system Python's cryptography; nothing is installed in the signing job.
        self.assertNotIn("apt-get", sign)
        self.assertRegex(_read("ci/Containerfile"), r"(?m)^\s+.*\bpython3-cryptography\b")
        # It takes the release artifacts of its own run, and passes on the signature alone.
        self.assertIn(f"path: release/\n          key: release-assets-{RUN_KEY}\n"
                      f"          restore-keys: release-assets-{RUN_ID}-\n          fail-on-cache-miss: true\n", sign)
        self.assertIn("run: test -s release/SHA256SUMS.minisig\n", sign)
        self.assertIn(f"path: release/SHA256SUMS.minisig\n          key: release-signature-{RUN_KEY}\n", sign)
        # Every action the signing job uses is pinned by commit.
        for use in re.findall(r"uses: (\S+)", sign):
            with self.subTest(uses=use):
                self.assertRegex(use, r"@[0-9a-f]{40}$")

    def test_files_pass_between_jobs_as_cache_entries_of_the_run(self) -> None:
        for workflow in (self.workflow, _read(".github/workflows/macos.yml")):
            self.assertNotIn("download-artifact", workflow)
        self.assertNotIn("upload-artifact", self.workflow)
        # What each job passes on, and who must find it. One path string per entry: an entry is found by key and paths.
        handoffs = {
            "release-assets": ("release/", "release-artifacts",
                               {SIGN_JOB, "publish-debian", "github-release", MACOS_BUILD_JOB, "finalize"}),
            "release-signature": ("release/SHA256SUMS.minisig", SIGN_JOB, {"github-release"}),
            "release-macos": ("pkg/", MACOS_BUILD_JOB, {"macos-publish", "macos-publish-pkg"}),
        }
        for what, (path, saver, readers) in handoffs.items():
            save = (f"uses: actions/cache/save@{CACHE_ACTION}\n        with:\n          path: {path}\n"
                    f"          key: {what}-{RUN_KEY}\n")
            restore = (f"uses: actions/cache/restore@{CACHE_ACTION}\n        with:\n          path: {path}\n"
                       f"          key: {what}-{RUN_KEY}\n          restore-keys: {what}-{RUN_ID}-\n"
                       "          fail-on-cache-miss: true\n")
            for name, job in self.jobs.items():
                with self.subTest(handoff=what, job=name):
                    self.assertEqual(save in job, name == saver)
                    self.assertEqual(restore in job, name in readers)
                    self.assertEqual(f"key: {what}-" in job, name == saver or name in readers)
        # A job that built nothing fails itself, not the job that would miss the entry.
        self.assertIn("run: test -s release/SHA256SUMS\n", self.jobs["release-artifacts"])
        self.assertIn('cp "$VH_CANDIDATE_DIR"/pkg/* pkg/', self.jobs[MACOS_BUILD_JOB])

    def test_github_release_publishes_only_a_verified_signature(self) -> None:
        state = self.jobs["release-check"]
        self.assertIn("signing: ${{ steps.state.outputs.signing }}", state)
        self.assertIn("vlr status --json", state)
        release = self.jobs["github-release"]
        # Runs when sign succeeded or was skipped (no [signing]); vlr github-release refuses an unsigned release.
        self.assertIn("(needs.sign.result == 'success' || needs.sign.result == 'skipped')", release)
        self.assertIn("needs.publish-debian.result == 'success'", release)
        download = release.index(f"path: release/SHA256SUMS.minisig\n          key: release-signature-{RUN_KEY}\n"
                                 f"          restore-keys: release-signature-{RUN_ID}-\n"
                                 "          fail-on-cache-miss: true\n")
        self.assertLess(download, release.index("run: vlr github-release"))
        self.assertIn("if: needs.release-check.outputs.signing == 'true'", release)
        # vlr verifies Ed25519 through python3-cryptography, which the CI image installs for the system Python.
        self.assertRegex(_read("ci/Containerfile"), r"(?m)^\s+.*\bpython3-cryptography\b")

    def test_publication_waits_for_a_successful_signature(self) -> None:
        # vlr publish-deb and the Apthalla upload do not read the signature: the job order places them after it. A
        # skipped sign job is accepted only when release.toml has no [signing].
        accepted = ("(needs.sign.result == 'success' ||\n"
                    "       (needs.sign.result == 'skipped' && needs.release-check.outputs.signing != 'true'))")
        for name in ("publish-debian", "macos-publish-pkg"):
            with self.subTest(job=name):
                job = self.jobs[name]
                self.assertIn(SIGN_JOB, _needs(job))
                self.assertIn(accepted, job)
        self.assertIn("needs.release-artifacts.result == 'success'", self.jobs["publish-debian"])
        # Every other publishing job runs after sign, directly or through publish-debian or github-release.
        for name in ("github-release", "macos-publish", "docs-publish", "finalize"):
            with self.subTest(job=name):
                self.assertTrue(_needs(self.jobs[name]) & {SIGN_JOB, "publish-debian", "github-release"})

    def test_composite_build_action_does_not_recheckout(self) -> None:
        # A nested checkout without `ref` reset the workspace to github.sha, ignoring the dispatch ref.
        self.assertNotIn("actions/checkout", _read(".github/actions/build/action.yml"))

    def test_python_suites_run_with_count_floors_and_shellcheck_in_ci_and_release(self) -> None:
        for path in (".github/workflows/release.yml", ".github/workflows/build_and_test.yml"):
            text = _read(path)
            with self.subTest(path=path):
                self.assertIn("bash tools/dev/verify.sh release packaging lifecycle", text)
                self.assertIn("bash .github/scripts/shellcheck.sh", text)
                self.assertNotIn("unittest discover", text)
        self.assertIn("run_suite", _read("tools/dev/verify.sh"))

    def test_ci_apt_calls_wait_for_the_dpkg_lock(self) -> None:
        # Self-hosted runners run their own apt maintenance; apt's default 120s lock wait failed builds.
        for path in (".github/workflows/release.yml", ".github/workflows/build_and_test.yml",
                     ".github/actions/setup_valkyrianlabs_tools/action.yml", "bin/setup/install_deps.sh"):
            text = _read(path)
            for match in re.finditer(r"\bapt(?:-get)?\s+(?:-\S+\s+\S+\s+)*(update|install)\b[^\n]*", text):
                line = match.group(0)
                with self.subTest(path=path, line=line):
                    self.assertTrue("DPkg::Lock::Timeout" in line or "APT_LOCK_OPTS" in line)

    def test_every_job_that_checks_or_builds_the_web_syncs_the_icons_first(self) -> None:
        for path in (".github/workflows/release.yml", ".github/workflows/build_and_test.yml"):
            jobs = _jobs(_read(path))
            for name, job in jobs.items():
                uses_web = [a for a in ("./.github/actions/test_web", "./.github/actions/runner") if a in job]
                if not uses_web:
                    continue
                with self.subTest(path=path, job=name):
                    if "./.github/actions/runner" in job:
                        continue  # the runner action syncs through build/build_web (checked below)
                    self.assertIn("./.github/actions/sync_web_icons", job)
                    self.assertLess(job.index("./.github/actions/sync_web_icons"), job.index("./.github/actions/test_web"))
        runner = _read(".github/actions/runner/action.yml")
        self.assertLess(runner.index("./.github/actions/build"), runner.index("./.github/actions/test_web"))

    def test_web_typecheck_generates_its_own_next_types(self) -> None:
        # next-env.d.ts (the *.svg / *.png module types) is generated, not committed. release.yml's web-verify runs the
        # checks without a build, so the typecheck must generate it (v1.11.0 and v1.11.1 failed there).
        import json
        scripts = json.loads(_read("web/package.json"))["scripts"]
        self.assertTrue(scripts["typecheck"].startswith("next typegen && "), scripts["typecheck"])

    def test_cpp_and_web_builds_sync_private_icons_through_one_script(self) -> None:
        self.assertIn("web/bin/sync_private_icons.sh", _read(".github/actions/sync_web_icons/action.yml"))
        self.assertIn("sync_private_icons.sh", _read("web/bin/build_release_payload.sh"))
        # The CI C++ build job runs on the ci-heavy VM, which has no icon store: only the web build syncs icons.
        self.assertIn("./.github/actions/sync_web_icons", _read(".github/actions/build_web/action.yml"))
        self.assertNotIn("sync_web_icons", _read(".github/actions/build/action.yml"))


class ReleaseTomlContractTests(unittest.TestCase):
    config = tomllib.loads(_read("release.toml"))

    def test_vl_release_supports_signed_checksums(self) -> None:
        # vlr sign, vlr verify-signature, [signing] and the github-release signature gate arrived in vl-release 0.8.0.
        self.assertEqual(self.config["tool"]["requires"], ">=0.8.0,<1")

    def test_every_version_file_is_managed(self) -> None:
        self.assertEqual(self.config["version"]["canonical"], "VERSION")
        targets = {(t["kind"], t["path"]) for t in self.config["version"]["targets"]}
        self.assertEqual(targets, {("meson", "meson.build"), ("package_json", "web/package.json")})

    def _packages(self) -> dict[str, dict]:
        return {package["name"]: package for package in self.config["debian"]["packages"]}

    def test_every_binary_package_has_a_contract(self) -> None:
        # vlr validate-artifacts requires a contract per built .deb and vice versa; debian/control is the list.
        control = _read("debian/control")
        built = set(re.findall(r"(?m)^Package: (\S+)$", control))
        self.assertEqual(set(self._packages()), built)
        self.assertEqual(built, {"vaulthalla", "vaulthalla-preview-cad", "vaulthalla-preview-media"})

    def test_helper_packages_carry_only_their_helper(self) -> None:
        packages = self._packages()
        self.assertIn("usr/lib/vaulthalla/helpers/*", packages["vaulthalla"]["forbidden_paths"])
        for name in ("vaulthalla-preview-cad", "vaulthalla-preview-media"):
            with self.subTest(package=name):
                package = packages[name]
                self.assertEqual(package["architecture"], "amd64")
                self.assertIn(f"usr/lib/vaulthalla/helpers/{name}", package["required_paths"])
                for path in ("usr/bin/*", "etc/*", "lib/systemd/*", "usr/share/vaulthalla/*"):
                    self.assertIn(path, package["forbidden_paths"])

    def test_package_contract_keeps_the_product_invariants(self) -> None:
        package = self._packages()["vaulthalla"]
        self.assertEqual(self.config["debian"]["packages"][0]["name"], "vaulthalla")
        for path in ("usr/bin/vh", "usr/lib/vaulthalla/lifecycle", "usr/share/vaulthalla-web/server.js",
                     "usr/share/vaulthalla/psql/000_schema.sql", "lib/systemd/system/vaulthalla.service",
                     "usr/share/vaulthalla/password-lists/dictionary.txt",
                     "usr/share/vaulthalla/password-lists/common-passwords.txt"):
            self.assertIn(path, package["required_paths"])
        for path in ("lib/systemd/system/vaulthalla-cli.socket", "lib/systemd/system/vaulthalla-cli.service"):
            self.assertIn(path, package["forbidden_paths"])  # #110
        self.assertIn(
            {"member": "usr/share/vaulthalla/config/config.yaml", "source": "deploy/config/config.yaml"},
            package["identical_files"],
        )

    def test_local_secrets_never_reach_the_build_tree(self) -> None:
        excluded = set(self.config["debian"]["build_excludes"])
        for path in (".bashrc", "cloudflare.ini", "config.yaml", "deploy/vaulthalla.env", "deploy/bashrc"):
            self.assertIn(path, excluded)

    def test_web_payload_is_built_before_packaging_and_shipped(self) -> None:
        self.assertEqual(self.config["debian"]["pre_build"],
                         [["bash", "web/bin/build_release_payload.sh", "build/web-payload"]])
        self.assertEqual(self.config["debian"]["extra_artifacts"],
                         ["build/web-payload/vaulthalla-web_*_next-standalone.tar.gz"])

    def test_apt_publication_target(self) -> None:
        self.assertEqual(self.config["publish"]["apt"]["repository_url"], "https://apt.valkyrianlabs.com")

    def test_published_history_is_only_written_by_vl_release(self) -> None:
        changelog = _read("debian/changelog")
        top = changelog.splitlines()[0]
        self.assertRegex(top, r"^vaulthalla \(\d+\.\d+\.\d+-\d+\) ")
        version = re.search(r"\((\d+\.\d+\.\d+)-\d+\)", top).group(1)
        current = _read("VERSION").strip()
        # The top entry is a published release: older than VERSION while a release is staged, equal once recorded.
        self.assertLessEqual(tuple(map(int, version.split("."))), tuple(map(int, current.split("."))))


if __name__ == "__main__":
    unittest.main()
