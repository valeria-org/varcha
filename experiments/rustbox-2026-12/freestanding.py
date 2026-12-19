"""Run tools/verify.py's freestanding step for the given targets, offline with an empty Cargo home."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2]).resolve()
sys.path.insert(0, str(root / "tools"))
import verify

with tempfile.TemporaryDirectory(prefix="varcha-free-") as home:
    env = dict(os.environ, CARGO_HOME=home, CARGO_NET_OFFLINE="true", CARGO_TARGET_DIR=str(output))
    env.update(arg.split("=", 1) for arg in sys.argv[3:] if "=" in arg)

    def cargo(*options, capture=False):
        cmd = ["cargo", *options]
        print("+", *cmd, flush=True)
        return subprocess.run(cmd, check=True, cwd=root, env=env, text=True,
                              stdout=subprocess.PIPE if capture else None).stdout

    for target in ("aarch64-unknown-none", "x86_64-unknown-none"):
        verify.freestanding(cargo, output, target)
