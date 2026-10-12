#!/usr/bin/env python3
"""
run_step_with_fake_getpass.py -- test-harness launcher ONLY, used to drive the real, unmodified
scripts/standalone/step*.py scripts non-interactively against tests/mock_fmc_server.py.

WHY THIS EXISTS
    On Windows, getpass.getpass() ignores stdin redirection entirely -- it always reads from the
    real console (CONIN$) via msvcrt, so piping a fake password into a step script's stdin hangs
    forever instead of being read. This wrapper monkeypatches getpass.getpass to a plain input()
    call, IN THIS PROCESS ONLY, before running the target script -- the exact same technique
    tests/test_fmc_integration.py already uses via unittest.mock.patch("getpass.getpass"), just
    applied to a subprocess-style run instead of an in-process unittest.

    This does NOT modify scripts/fmc_toolkit.py or any step*.py file on disk, and it has zero
    effect on a real run against a real FMC (a real invocation never imports this file) -- the
    hidden-password requirement in the actual shipped scripts is completely untouched. This exists
    purely so a non-interactive test session can exercise the real batch-approval/prompt flow
    against tests/mock_fmc_server.py, since the mock's password is not a real secret.

USAGE
    python tests/run_step_with_fake_getpass.py scripts/standalone/stepN_....py --source <file>
    (stdin still supplies every answer, including the password, as a plain line each)
"""
import runpy
import sys
import getpass

getpass.getpass = input  # module-attribute patch -- affects every `getpass.getpass(...)` call
                          # made from here on, including inside fmc_toolkit.py's own `import getpass`

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("usage: run_step_with_fake_getpass.py <script.py> [args...]")
        sys.exit(2)
    target = sys.argv[1]
    sys.argv = sys.argv[1:]
    runpy.run_path(target, run_name="__main__")
