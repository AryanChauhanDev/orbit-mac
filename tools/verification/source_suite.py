"""Explicit source test inventory, separate from installation and distribution."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

# Excluded even when passing. No production or test signing, install or removal.
DISTRIBUTION = (
    "test_quick_install_staging.", "test_version_binding_v253.",
    "test_hardening.UpdateVerifyTest.", "test_safety_failclosed_v252.TestSignedInstaller.",
    "test_v25_efficiency.InstallRollbackTest.", "test_v25_efficiency.UninstallTest.",
)


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def main():
    # Explicit compile tests write bytecode even with -B. Keep their output
    # outside the extracted source so all source paths remain immutable.
    sys.pycache_prefix = str(Path(sys.argv[1]).parent.resolve() / "test-bytecode")
    sys.path.insert(0, str(Path("src").resolve()))
    discovered = list(flatten(unittest.defaultTestLoader.discover("tests")))
    included = [x for x in discovered if not x.id().startswith(DISTRIBUTION)]
    names = sorted(x.id() for x in included)
    if not names or len(names) != len(set(names)):
        raise SystemExit("Empty or duplicate tests")
    digest = hashlib.sha256(json.dumps(names, separators=(",", ":")).encode()).hexdigest()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(included))
    report = dict(inventory=digest, tests=result.testsRun,
                  excluded_distribution=len(discovered)-len(names),
                  failures=len(result.failures), errors=len(result.errors),
                  skips=len(result.skipped), expected_failures=len(result.expectedFailures),
                  unexpected_successes=len(result.unexpectedSuccesses))
    print(json.dumps(report))
    if (not result.wasSuccessful() or len(names) != result.testsRun or result.skipped
            or result.unexpectedSuccesses or result.expectedFailures):
        raise SystemExit(1)
    Path(sys.argv[1]).write_text(json.dumps(report))


if __name__ == "__main__":
    main()
