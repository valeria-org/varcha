"""Check a local wheel in another isolated CPython, including embeddable builds."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
# Use a child process to release the native library before removing the
# temporary directory on Windows. Do not rely on site, pip or PYTHONPATH.
LAUNCH = """
import runpy, sys
from pathlib import Path
home = Path(sys.argv.pop(1))
sys.path.insert(0, str(home))
from varcha import _abi
if Path(_abi.__file__).resolve().parent != home / 'varcha':
    raise ImportError('test did not load the unpacked package')
if _abi.library_path().resolve().parent != home / 'varcha':
    raise ImportError('test did not load the packaged native library')
sys.argv.pop(0)
if sys.argv[0] == 'unittest':
    runpy.run_module('unittest', run_name='__main__')
else:
    runpy.run_path(sys.argv[0], run_name='__main__')
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--python", type=Path, default=Path(sys.executable))
    args = parser.parse_args()
    interpreter = args.python.resolve(strict=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith("VARCHA_")}
    print(hashlib.sha256(args.wheel.read_bytes()).hexdigest(), args.wheel.name, flush=True)
    version = subprocess.check_output(
        [interpreter, "-I", "-B", "-c", "import platform; print(platform.python_version())"],
        text=True, env=env).strip()
    print("Testing Python", version, flush=True)
    with tempfile.TemporaryDirectory(prefix="varcha-wheel-") as tmp:
        base = Path(tmp).resolve()
        with zipfile.ZipFile(args.wheel) as wheel:
            wheel.extractall(base)

        def run(*cmd):
            subprocess.run([interpreter, "-I", "-B", "-c", LAUNCH, base, *cmd],
                           cwd=base, env=env, check=True)

        run("unittest", "discover", "-s", ROOT / "bindings/python/tests")
        run(ROOT / "tools/check_native_abi.py", ROOT / "bindings/c/include/varcha.h")
        run(ROOT / "tools/check_batches.py")


if __name__ == "__main__":
    main()
