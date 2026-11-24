"""Exercise the Funnel entry point without opening any public endpoints."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
BASH = os.environ.get("PRIVACYGATE_TEST_BASH") or (shutil.which("bash") if os.name == "posix" else None)

HARNESS = r"""
docker() {
    case "$1" in
        ps)
            [ "$FAIL_DOCKER" != "ps" ] || return 1
            printf '%s\n' 'fixture internal-api'
            ;;
        inspect)
            [ "$FAIL_DOCKER" != "inspect" ] || return 1
            printf '%s' "$INSPECT_OUTPUT"
            ;;
    esac
}
python3() { "$TEST_PYTHON" "$@"; }
fake_tailscale() {
    if [ "$1" = status ]; then
        printf '%s\n' '{"Self":{"DNSName":"privacygate.test."}}'
    elif [ "$1" = funnel ] && [ "$2" = --bg ]; then
        printf '%s\n' 'PUBLICATION_REQUESTED'
    fi
}
export -f docker python3 fake_tailscale
export TAILSCALE=fake_tailscale
bash infra/scripts/funnel.sh up
"""


@unittest.skipUnless(BASH, "Bash required")
class FunnelPublication(unittest.TestCase):
    def run_funnel(self, *entries, failure=""):
        env = dict(os.environ, TEST_PYTHON=sys.executable, FAIL_DOCKER=failure,
                   INSPECT_OUTPUT="\n".join(json.dumps(entry) for entry in entries))
        return subprocess.run([BASH, "-c", HARNESS], cwd=ROOT, env=env, capture_output=True,
                              timeout=15, text=True, encoding="utf-8", errors="replace")

    def test_enforce_and_default_allow_publication(self):
        for entries in ((), ("GATE_MODE=enforce",), ("GATE_MODE= Enforce ",)):
            with self.subTest(entries=entries):
                result = self.run_funnel(*entries)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("PUBLICATION_REQUESTED", result.stdout)

    def test_unsafe_or_ambiguous_modes_block_publication(self):
        for entries in (("GATE_MODE=baseline",), ("GATE_MODE=\tBaseline ",),
                        ("GATE_MODE=unknown",), ("GATE_MODE=enforce", "GATE_MODE=enforce")):
            with self.subTest(entries=entries):
                result = self.run_funnel(*entries)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("PUBLICATION_REQUESTED", result.stdout)

    def test_docker_lookup_failure_blocks_publication(self):
        for failure in ("ps", "inspect"):
            with self.subTest(failure=failure):
                result = self.run_funnel(failure=failure)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn("PUBLICATION_REQUESTED", result.stdout)
