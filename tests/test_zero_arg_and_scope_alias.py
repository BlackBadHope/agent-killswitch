"""Regression tests for zero-arg status default and --scope alias."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_killswitch.core import main


class TestZeroArgAndScopeAlias(unittest.TestCase):
    def test_zero_arg_with_state_defaults_to_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(["--state", state])
            self.assertEqual(rc, 0)
            self.assertIn("agent-killswitch", buf.getvalue())

    def test_check_accepts_scope_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            rc_off = main(["--state", state, "scope-off", "deploy"])
            self.assertEqual(rc_off, 0)
            rc_chk = main(["--state", state, "check", "--vendor", "claude", "--scope", "deploy"])
            self.assertEqual(rc_chk, 3)


if __name__ == "__main__":
    unittest.main()
