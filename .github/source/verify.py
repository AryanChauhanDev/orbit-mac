"""Read-only source verification. No installation, signing or release authority."""
import hashlib
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
CANDIDATE = "7139db13fd8e8b015a08bb78031baaca259124dd"
TREE = "cac0ac4a9053ae2cd163632ff89a14a780ffa59f"
BATCH = 200
TOTAL = 1000
SUITE = dict(tests=822, failures=0, errors=0, skips=0, expected_failures=0,
             unexpected_successes=0, excluded_distribution=23,
             inventory="b75ed96f61218a111ddd7977ec079a00e12b120202a43eadb9fea4575216209b")
STAGES = ["clean source", "compile", "shell", "plist", "unittest", "live socket", "unchanged source"]


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args], text=True, timeout=30).strip()


def identity():
    env = os.environ
    require(env.get("GITHUB_ACTIONS") == "true" and env.get("GITHUB_RUN_ATTEMPT") == "1"
            and env.get("GITHUB_REPOSITORY") == "AryanChauhanDev/orbit-mac"
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("CANDIDATE_SHA") == CANDIDATE, "Unapproved candidate, trigger or rerun")
    gate, run = env["GITHUB_SHA"], env["GITHUB_RUN_ID"]
    require(re.fullmatch("[0-9a-f]{40}", gate) and re.fullmatch("[1-9][0-9]*", run), "Bad run identity")
    require(git(HERE, "rev-parse", "HEAD") == gate and not git(HERE, "status", "--porcelain"),
            "Verification checkout changed")
    return dict(candidate=CANDIDATE, tree=TREE, gate=gate, run=run, attempt=1)


def inventory(root):
    result = {}
    for p in root.rglob("*"):
        require(not p.is_symlink(), "Unexpected link")
        if not p.is_dir():
            require(p.is_file(), "Unexpected source object")
            result[p.relative_to(root)] = (digest(p), p.stat().st_mode & 0o111)
    return result


def read_sample(path):
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(2)
        conn.connect(str(path))
        with conn.makefile("rb") as reader:
            return json.loads(reader.readline(16384))


def worker_check(root, env, log):
    endpoint = Path(env["HOME"]) / ".orbit-live/metrics.sock"
    worker = subprocess.Popen([sys.executable, "-B", "-s", "-m", "sys_optimizer.live"],
                              cwd=root/"src", env=env, stdin=subprocess.DEVNULL,
                              stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 20
        previous = None
        while time.monotonic() < deadline:
            require(worker.poll() is None, "Worker exited early")
            if endpoint.is_socket():
                row = read_sample(endpoint)
                if row.get("available") and 0 <= time.time()-row["at"] < 3:
                    if previous and row["seq"] > previous["seq"] and row["at"] > previous["at"]:
                        require(not row["gap"] and 0 <= row["cpu"] <= 100
                                and row["self_rss"] > 0 and row["visible"] >= 1,
                                "Missing live CPU, RSS or process evidence")
                        return
                    previous = row
            time.sleep(0.1)
        raise RuntimeError("No consecutive live samples")
    finally:
        if worker.poll() is None:
            worker.terminate()
            try:
                worker.wait(timeout=5)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()


def run_round(archive, folder, index):
    path = folder / f"round-{index:04d}.log"
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="orbit-src-") as tmp, path.open("x") as log:
        temp = Path(tmp)
        root, home = temp/"source", temp/"home"
        for d in (root, home, temp/"tmp"):
            d.mkdir(mode=0o700)
        with tarfile.open(archive, "r:") as source:
            source.extractall(root, filter="data")
        before = inventory(root)
        env = dict(HOME=str(home), TMPDIR=str(temp/"tmp"), PYTHONNOUSERSITE="1",
                   PYTHONDONTWRITEBYTECODE="1", LANG="en_US.UTF-8", LC_ALL="en_US.UTF-8",
                   PATH=f"{Path(sys.executable).parent}:/usr/bin:/bin:/usr/sbin:/sbin")

        def step(*command):
            subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL, env=env,
                           stdout=log, stderr=subprocess.STDOUT, check=True, timeout=240)

        step(sys.executable, "-W", "error::SyntaxWarning", "-c",
             "from pathlib import Path\nfor d in ['src','tests']:\n"
             " for p in Path(d).rglob('*.py'): compile(p.read_bytes(), str(p), 'exec')")
        step("/bin/zsh", "-n", "bin/sys-auto-optimize")
        step("/usr/bin/plutil", "-lint", "launchd/dev.orbit.live.plist.template")
        report = temp / "suite.json"
        step(sys.executable, HERE/"suite.py", report)
        suite = json.loads(report.read_bytes())
        require(suite == SUITE, "Inventory changed, skipped or unsuccessful tests")
        worker_check(root, env, log)
        after = inventory(root)
        changes = [str(p) for p in before.keys() | after.keys() if before.get(p) != after.get(p)]
        require(not changes, f"Source changed during testing: {changes[:10]}")
        print(f"Source round {index} passed", file=log)
    return dict(number=index, suite=suite, stages=STAGES, log_sha256=digest(path))


def batch(root, folder, first, expected, *, local=False):
    require(platform.system() == "Darwin" and platform.machine() == "arm64"
            and sys.version_info[:2] == (3, 12), "Requires macOS arm64 and CPython 3.12")
    require(first in range(1, TOTAL+1, BATCH), "Invalid batch boundary")
    require(git(root, "rev-parse", "HEAD") == CANDIDATE
            and git(root, "rev-parse", "HEAD^{tree}") == TREE
            and not git(root, "status", "--porcelain"), "Candidate changed")
    folder.mkdir(parents=True, exist_ok=False)
    rows = []
    with tempfile.TemporaryDirectory() as temp:
        archive = Path(temp)/"source.tar"
        git(root, "archive", "-o", str(archive), CANDIDATE)
        original = digest(archive)
        for i in range(first, first+(1 if local else BATCH)):
            require(digest(archive) == original, "Archive changed")
            rows.append(run_round(archive, folder, i))
            print(f"Checked source round {i}", flush=True)
    result = dict(identity=expected, first=first, runner=platform.mac_ver()[0], arch=platform.machine(),
                  python=platform.python_version(), rounds=rows)
    (folder/"batch.json").write_text(json.dumps(result, indent=2))


def batch_name(first, run):
    return f"orbit-source-{first}-run-{run}-attempt-1"


def validate(folder, first, expected):
    require(folder.is_dir() and not folder.is_symlink(), "Missing or linked batch")
    names = {"batch.json"} | {f"round-{i:04d}.log" for i in range(first, first+BATCH)}
    require({p.name for p in folder.iterdir()} == names and all(
        p.is_file() and not p.is_symlink() and p.stat().st_size > 0 for p in folder.iterdir()),
        "Unexpected files or missing evidence")
    receipt = json.loads((folder/"batch.json").read_bytes())
    require(receipt["identity"] == expected and receipt["first"] == first
            and receipt["arch"] == "arm64" and receipt["runner"]
            and receipt["python"].startswith("3.12.") and len(receipt["rounds"]) == BATCH,
            "Wrong source, runner, run or round count")
    for i, row in enumerate(receipt["rounds"], first):
        log = folder / f"round-{i:04d}.log"
        require(row == dict(number=i, suite=SUITE, stages=STAGES, log_sha256=digest(log)),
                f"Invalid round {i}")
        require(log.read_bytes().endswith(f"Source round {i} passed\n".encode()), "Incomplete log")
    return digest(folder/"batch.json")


def aggregate(folder, expected):
    jobs = {batch_name(n, expected["run"]):n for n in range(1, TOTAL+1, BATCH)}
    require({p.name for p in folder.iterdir()} == set(jobs), "Incomplete batches")
    hashes = {name:validate(folder/name, n, expected) for name,n in jobs.items()}
    return dict(identity=expected, hosted_source_rounds=TOTAL, suite=SUITE,
                batch_hashes=hashes, release_authorized=False, physical_mac_verified=False)


if __name__ == "__main__":
    action, target = sys.argv[1:]
    output = Path(target)
    expected = identity()
    if action == "batch":
        batch(Path("candidate").resolve(), output, int(os.environ["FIRST"]), expected)
    elif action == "aggregate":
        result = aggregate(output, expected)
        (output/"receipt.json").write_text(json.dumps(result, indent=2))
    else:
        raise SystemExit("Invalid action")
