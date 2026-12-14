"""Verify archived Markdown links and optionally check SDK and wheel source parity."""
import argparse
from pathlib import Path, PurePosixPath
import posixpath
import re
from urllib.parse import unquote, urlsplit
import zipfile


def local_destinations(document, text):
    # All manuals in the product currently use inline Markdown links.
    for match in re.finditer(r"\]\(([^)\s]+)", text):
        link = urlsplit(match[1].removeprefix("<").removesuffix(">"))
        if link.netloc or link.scheme or not link.path:
            continue
        target = unquote(link.path)
        yield match[1], posixpath.normpath(posixpath.join(posixpath.dirname(document), target))


def check(archive):
    count = 0
    broken = []
    with zipfile.ZipFile(archive) as package:
        members = set(package.namelist())
        paths = members | {str(p) for name in members for p in PurePosixPath(name).parents}
        for name in sorted(members):
            if not name.endswith(".md"):
                continue
            # This installation template is relocated to the SDK root.
            # Check its links there, after both native headers are installed.
            if name == "varcha/cmake/SDK.md" and "varcha/Cargo.toml" in members:
                continue
            text = package.read(name).decode("utf-8")
            for link, target in local_destinations(name, text):
                count += 1
                if target not in paths:
                    broken.append(f"{name} -> {link}")
    if broken:
        raise ValueError(f"{archive.name} has unresolved local file links\n" +
                         "\n".join(sorted(set(broken))))
    if not count:
        raise ValueError(f"{archive.name} lacks the expected documentation links")
    print(f"{archive.name} checked {count} local documentation links")


def check_bindings(sdk, wheel):
    """Build-host check. A guest testing an archived SDK need not have the sources."""
    root = Path(__file__).resolve().parents[1] / "bindings"
    headers = [root / "c/include/varcha.h", root / "cpp/include/varcha.hpp"]
    python = root / "python/varcha"
    modules = [*sorted(python.glob("*.py")), python / "py.typed"]

    def compare(package, expected, actual):
        if sorted(actual) != sorted(expected):
            raise ValueError(f"{package.filename} unexpected binding files {sorted(actual)}")
        for key, path in expected.items():
            installed = package.read(key).replace(b"\r\n", b"\n")
            if installed != path.read_bytes().replace(b"\r\n", b"\n"):
                raise ValueError(f"{package.filename} stale binding {key}")

    with zipfile.ZipFile(sdk) as package:
        members = [name for name in package.namelist() if "/include/" in name]
        prefixes = {name.split("/")[0] for name in members}
        if len(prefixes) != 1:
            raise ValueError(f"{sdk.name} needs a single SDK include directory")
        prefix, = prefixes
        compare(package, {f"{prefix}/include/{p.name}": p for p in headers}, members)
        ledger = root.parent / "consumers/examples/profile-bits.csv"
        compare(package, {f"{prefix}/examples/{ledger.name}": ledger},
                [name for name in package.namelist() if name.endswith("/" + ledger.name)])
    with zipfile.ZipFile(wheel) as package:
        members = [name for name in package.namelist() if name.endswith((".py", "/py.typed"))]
        compare(package, {f"varcha/{p.name}": p for p in modules}, members)
    print(f"Matched {len(headers)} SDK headers and {len(modules)} Python binding files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives", type=Path, nargs="+")
    parser.add_argument("--bindings", action="store_true",
                        help="also compare an SDK ZIP and a wheel with current binding sources")
    args = parser.parse_args()
    if args.bindings:
        if len(args.archives) != 2:
            parser.error("--bindings requires SDK.zip and wheel.whl")
        check_bindings(*args.archives)
    for archive in args.archives:
        check(archive)


if __name__ == "__main__":
    main()
