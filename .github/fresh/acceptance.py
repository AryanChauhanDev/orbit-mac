"""Read-only Orbit acceptance evidence; never signs or publishes anything."""

import argparse
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path


TOTAL = 1000
BATCH_SIZE = 50
MIN_TESTS = 807
VERIFIER_SHA = "692ed9a6dcb2685daba951e020dd822db7c8d069"
HEX_SHA = re.compile(r"[0-9a-f]{40}\Z")
HEX_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
# This builder is not executed by the gate or by the installed CLI.
UNSIGNED_NON_RUNTIME = {"LICENSE", "scripts/build-release.sh"}
STAGES = ("compile", "shell", "unittest", "payload", "install", "cli", "uninstall")


class GateError(Exception):
    """A result that cannot contribute to the acceptance streak."""


def need(condition, message):
    if not condition:
        raise GateError(message)


def sha(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def identity(env):
    candidate, version, gate = (
        env.get("ORBIT_CANDIDATE_SHA", ""), env.get("ORBIT_VERSION", ""),
        env.get("ORBIT_GATE_SHA", ""),
    )
    run_id = env.get("GITHUB_RUN_ID", "")
    need(HEX_SHA.fullmatch(candidate) and HEX_SHA.fullmatch(gate),
         "candidate and workflow must both be exact commit SHAs")
    need(candidate == "fcb747b79f8fc5a21c51ec561c41c2fe92918d95" and version == "2.5.5", "unapproved fresh build")
    need(VERSION.fullmatch(version), "invalid requested release version")
    need(re.fullmatch(r"[1-9][0-9]*", run_id), "missing GitHub run identifier")
    need(env.get("GITHUB_ACTIONS") == "true" and
         env.get("GITHUB_REPOSITORY", "").lower() == "aryanchauhandev/orbit-mac" and
         env.get("GITHUB_REF") == "refs/heads/main" and
         env.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
         env.get("GITHUB_RUN_ATTEMPT") == "1",
         "only a new manual dispatch on main can generate acceptance evidence")
    return dict(candidate_sha=candidate, version=version, gate_sha=gate,
                verifier_sha=VERIFIER_SHA, run_id=run_id, run_attempt=1)


def intervals():
    return [(first, first + BATCH_SIZE - 1)
            for first in range(1, TOTAL + 1, BATCH_SIZE)]


def batch_name(first, last, run_id):
    return f"orbit-rounds-{first}-{last}-run-{run_id}-attempt-1"


def git_value(root, *args):
    return subprocess.check_output(["git", "-C", str(root), *args],
                                   encoding="utf-8", timeout=30).strip()


def exact_checkout(root, commit):
    need(git_value(root, "rev-parse", "HEAD") == commit,
         f"{root.name} checkout is not pinned to {commit}")
    need(git_value(root, "rev-parse", "--abbrev-ref", "HEAD") == "HEAD",
         f"{root.name} checkout is not detached")
    need(not git_value(root, "status", "--porcelain", "--untracked-files=all"),
         f"{root.name} checkout is not clean")


def regular(path):
    return path.is_file() and not path.is_symlink()


def inventory(root):
    actual = set()
    for relative in ("src", "bin", "config", "launchd", "scripts"):
        base = root / relative
        need(base.is_dir() and not base.is_symlink(), f"invalid payload directory {relative}")
        for path in base.rglob("*"):
            need(not path.is_symlink(), f"symlink in payload: {path.relative_to(root)}")
            if path.is_dir():
                continue
            need(regular(path), f"nonregular payload path: {path.relative_to(root)}")
            actual.add(path.relative_to(root).as_posix())
    if (root / "LICENSE").exists() or (root / "LICENSE").is_symlink():
        need(regular(root / "LICENSE"), "unexpected LICENSE object")
        actual.add("LICENSE")
    return actual


def checked_manifest(root, version, expected_manifest_hash=None):
    manifest_path = root / "orbit-manifest.json"
    need(regular(manifest_path), "missing regular production payload manifest")
    raw = manifest_path.read_bytes()
    manifest_hash = hashlib.sha256(raw).hexdigest()
    if expected_manifest_hash is not None:
        need(manifest_hash == expected_manifest_hash, "production manifest changed")
    manifest = json.loads(raw)
    need(manifest.get("artifact") == "payload" and manifest.get("version") == version,
         "production payload manifest/version does not match the request")
    files = manifest.get("files")
    actual = inventory(root)
    need(isinstance(files, dict) and bool(files), "manifest has no file inventory")
    need(set(files) <= actual and actual - files.keys() <= UNSIGNED_NON_RUNTIME,
         "signed inventory does not cover exactly the runtime payload")
    for rel, digest in files.items():
        need(isinstance(digest, str) and HEX_DIGEST.fullmatch(digest)
             and sha(root / rel) == digest, f"payload file changed: {rel}")
    install_lines = (root / "scripts/install.sh").read_text(encoding="utf-8").splitlines()
    versions = [line for line in install_lines if line.startswith("EXPECTED_VERSION=")]
    need(versions == [f'EXPECTED_VERSION="{version}"'], "installer version mismatch")
    return manifest_hash


# A separate interpreter for every round; test state does not carry over. An
# expected failure, skipped test, shrinking inventory or a pass with no tests
# must not appear as an acceptance pass.
DISCOVER = """
import hashlib, json, sys, unittest
from pathlib import Path
def all_ids(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from all_ids(item)
        else:
            yield item.id()
suite = unittest.defaultTestLoader.discover("tests", pattern="test_*.py")
ids = sorted(all_ids(suite))
result = unittest.TextTestRunner(verbosity=2).run(suite)
report = {"tests": result.testsRun, "inventory_sha256": hashlib.sha256(
    json.dumps(ids, separators=(",", ":")).encode()).hexdigest(),
    "failures": len(result.failures), "errors": len(result.errors),
    "skips": len(result.skipped), "expected_failures": len(result.expectedFailures),
    "unexpected_successes": len(result.unexpectedSuccesses)}
Path(sys.argv[1]).write_text(json.dumps(report), encoding="utf-8")
sys.exit(0 if result.wasSuccessful() and not any(
    report[k] for k in ("skips", "expected_failures", "unexpected_successes"))
    and sys.argv[2].isdigit() and len(ids) == len(set(ids)) == result.testsRun
    and result.testsRun >= int(sys.argv[2]) else 1)
"""


def step(log, argv, root, env, timeout=180):
    log.write(f"\n> {argv[0]} {argv[1] if len(argv) > 1 else ''}\n")
    log.flush()
    subprocess.run(argv, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT,
                   stdin=subprocess.DEVNULL, check=True, timeout=timeout)


def clean_environment(temp, home):
    python_dir = str(Path(sys.executable).parent)
    return dict(
        HOME=str(home), TMPDIR=str(temp / "tmp"), XDG_CONFIG_HOME=str(home / ".config"),
        XDG_CACHE_HOME=str(home / ".cache"), XDG_DATA_HOME=str(home / ".local/share"),
        PATH=f"{python_dir}:/usr/bin:/bin:/usr/sbin:/sbin",
        LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8", PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1",
        PYTHONPYCACHEPREFIX=str(temp / "pycache"),
    )


def valid_suite(report):
    return (type(report.get("tests")) is int and report["tests"] >= MIN_TESTS
            and isinstance(report.get("inventory_sha256"), str)
            and bool(HEX_DIGEST.fullmatch(report["inventory_sha256"]))
            and all(type(report.get(key)) is int and report[key] == 0 for key in (
                "failures", "errors", "skips", "expected_failures", "unexpected_successes")))


def run_round(archive_path, output, number, version, manifest_hash):
    log_path = output / f"round-{number:04d}.log"
    with tempfile.TemporaryDirectory(prefix=f"orbit-round-{number:04d}-") as td, \
            log_path.open("x", encoding="utf-8") as log:
        temp = Path(td)
        root, home = temp / "src", temp / "home"
        for folder in (root, home, temp / "tmp"):
            folder.mkdir(mode=0o700)
        with tarfile.open(archive_path, "r:") as archive:
            archive.extractall(root, filter="data")

        env = clean_environment(temp, home)
        files = sorted(p.relative_to(root).as_posix()
                       for name in ("src", "tests") for p in (root / name).rglob("*.py"))
        need(bool(files), "no Python sources to compile")
        step(log, [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", *files],
             root, env)
        for executable, path in (("zsh", "bin/sys-auto-optimize"), ("bash", "scripts/install.sh"),
                                 ("bash", "scripts/quick-install.sh"), ("bash", "scripts/uninstall.sh")):
            step(log, [executable, "-n", path], root, env)
        results = temp / "suite.json"
        step(log, [sys.executable, "-c", DISCOVER, str(results), str(MIN_TESTS)], root, env)
        report = json.loads(results.read_text(encoding="utf-8"))
        need(valid_suite(report), "required suite evidence incomplete")

        # The test suite cannot replace the already-verified production
        # payload before the installer smoke check and still get credit.
        checked_manifest(root, version, manifest_hash)
        step(log, ["bash", "scripts/install.sh", "--no-launchd"], root, env)
        config = home / ".config/sys-optimizer.conf"
        plist = home / "Library/LaunchAgents/com.user.sys-optimizer.plist"
        cli = home / ".local/bin/sysopt"
        need(regular(config) and stat.S_IMODE(config.stat().st_mode) == 0o600,
             "installed config permissions are not 0600")
        need(regular(plist) and cli.is_file(), "install did not produce the plist and CLI")
        step(log, ["plutil", "-lint", str(plist)], root, env)
        step(log, [str(cli), "--help"], root, env)
        step(log, ["bash", "scripts/uninstall.sh", "--purge", "--no-launchd"], root, env)
        need(not os.path.lexists(cli) and not os.path.lexists(plist),
             "isolated uninstall did not remove the app entry points")
        checked_manifest(root, version, manifest_hash)
        log.write(f"\nRound {number}/{TOTAL}: hosted checks passed.\n")
    return dict(round=number, stages=list(STAGES), suite=report, log_sha256=sha(log_path))


def write_json(path, value):
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")


def run_batch(args, env):
    expected = identity(env)
    first, last = int(env["ORBIT_FIRST_ROUND"]), int(env["ORBIT_LAST_ROUND"])
    need((first, last) in intervals(), "invalid batch boundaries")
    need(platform.system() == "Darwin" and env.get("RUNNER_OS") == "macOS" and
         bool(platform.mac_ver()[0]), "required hosted macOS checks unavailable")
    need(args.output.name == batch_name(first, last, expected["run_id"]),
         "incorrect output folder")
    args.output.mkdir(mode=0o700)
    exact_checkout(args.gate, expected["gate_sha"])
    exact_checkout(args.trusted, VERIFIER_SHA)
    exact_checkout(args.candidate, expected["candidate_sha"])

    verifier = args.trusted.resolve() / ".github/fresh/verify.py"
    need(regular(verifier), "pinned production verifier unavailable")
    manifest_hash = checked_manifest(args.candidate, expected["version"], "70e9fdf6041d54b5e597d760fa9c24119cfd4a614e4fea6f2d5d834183912b96")
    subprocess.run([sys.executable, str(verifier), "--manifest",
                    str(args.candidate.resolve() / "orbit-manifest.json"), "--payload-root",
                    str(args.candidate.resolve())], check=True, timeout=60)

    with tempfile.TemporaryDirectory(prefix="orbit-immutable-source-") as temp:
        archive = Path(temp) / "candidate.tar"
        with archive.open("xb") as sink:
            subprocess.run(["git", "-C", str(args.candidate), "archive", "--format=tar",
                            expected["candidate_sha"]], stdout=sink, check=True, timeout=60)
        records = []
        for number in range(first, last + 1):
            try:
                print(f"Starting round {number}/{TOTAL}", flush=True)
                records.append(run_round(archive, args.output, number,
                                         expected["version"], manifest_hash))
                print(f"Passed round {number}/{TOTAL}", flush=True)
            except (OSError, ValueError, GateError, subprocess.SubprocessError) as exc:
                raise GateError(f"round {number} failed: {exc}") from exc
            print(f"Round {number}/{TOTAL}: hosted checks passed; release is not authorized.",
                  flush=True)

    write_json(args.output / "batch.json", dict(
        identity=expected, first=first, last=last, manifest_sha256=manifest_hash,
        runner=dict(os="macOS", version=platform.mac_ver()[0],
                    machine=platform.machine(), python=platform.python_version()),
        rounds=records,
    ))


def verify_evidence(evidence, expected):
    manifest_hashes, suites = set(), set()
    runners = []
    all_numbers = []
    expected_dirs = {batch_name(a, b, expected["run_id"]) for a, b in intervals()}
    need({Path(ent).name for ent in evidence.iterdir()} == expected_dirs,
         "there must be exactly one artifact directory for every ordered batch")
    for first, last in intervals():
        folder = evidence / batch_name(first, last, expected["run_id"])
        need(folder.is_dir() and not folder.is_symlink(), "invalid batch artifact directory")
        expected_files = {f"round-{n:04d}.log" for n in range(first, last + 1)} | {"batch.json"}
        need({f.name for f in folder.iterdir()} == expected_files,
             f"missing or unexpected logs for batch {first}-{last}")
        need(regular(folder / "batch.json"), "invalid batch receipt")
        report = json.loads((folder / "batch.json").read_text(encoding="utf-8"))
        need(report.get("identity") == expected and report.get("first") == first
             and report.get("last") == last, "batch not from this exact candidate and run")
        digest = report.get("manifest_sha256")
        need(isinstance(digest, str) and HEX_DIGEST.fullmatch(digest), "invalid manifest digest")
        manifest_hashes.add(digest)
        runner = report.get("runner", {})
        need(runner.get("os") == "macOS" and all(
            isinstance(runner.get(key), str) and runner[key]
            for key in ("version", "machine", "python")), "missing hosted macOS runner evidence")
        if runner not in runners:
            runners.append(runner)
        rounds = report.get("rounds", [])
        need(len(rounds) == BATCH_SIZE, f"batch {first}-{last} incomplete")
        for number, entry in zip(range(first, last + 1), rounds):
            need(type(entry.get("round")) is int and entry["round"] == number and
                 entry.get("stages") == list(STAGES), f"round {number} absent or incomplete")
            suite = entry.get("suite", {})
            need(valid_suite(suite), f"round {number} has an incomplete suite")
            suites.add((suite["tests"], suite["inventory_sha256"]))
            log = folder / f"round-{number:04d}.log"
            need(regular(log) and log.stat().st_size > 0 and sha(log) == entry.get("log_sha256"),
                 f"round {number} log missing or changed")
            all_numbers.append(number)

    need(all_numbers == list(range(1, TOTAL + 1)) and len(suites) == len(manifest_hashes) == 1,
         "rounds, signed payload, or test inventory changed across the streak")
    test_count, suite_hash = suites.pop()
    return dict(identity=expected, hosted_rounds=TOTAL, tests_per_round=test_count,
                inventory_sha256=suite_hash, manifest_sha256=manifest_hashes.pop(),
                hosted_runners=runners, real_device_verified=False,
                signed_dmg_verified=False, release_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    batch = commands.add_parser("batch")
    for field in ("gate", "trusted", "candidate", "output"):
        batch.add_argument("--" + field, type=Path, required=True)
    aggregate = commands.add_parser("aggregate")
    aggregate.add_argument("--evidence", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.command == "batch":
            run_batch(args, os.environ)
        else:
            expected = identity(os.environ)
            exact_checkout(Path(__file__).resolve().parents[2], expected["gate_sha"])
            receipt = verify_evidence(args.evidence, expected)
            write_json(args.evidence / "acceptance.json", receipt)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, GateError,
            subprocess.SubprocessError, tarfile.TarError) as exc:
        print(f"Acceptance streak reset to 0/{TOTAL}: {exc}. "
              "Fix it and dispatch a new run at round 1.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
