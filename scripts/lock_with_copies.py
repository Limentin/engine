#!/usr/bin/env python3
"""Prints Cargo.lock as if the copies in `vendor` came from crates.io.

`cargo audit` only looks at what has a source. Our copies of quinn have none, so nobody would hear of a
flaw in them.
"""

import re
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SOURCE = 'source = "registry+https://github.com/rust-lang/crates.io-index"'


def with_copies(lock: str, copies: list[tuple[str, str]]) -> str:
    for name, version in copies:
        entry = f'name = "{name}"\nversion = "{version}"\n'
        if entry not in lock:
            raise ValueError(f"{name} {version} is not in Cargo.lock")
        lock = re.sub(re.escape(entry) + r"(?!source)", f"{entry}{SOURCE}\n", lock)
    return lock


def main() -> None:
    copies = []
    for manifest in sorted((REPO / "vendor").glob("*/Cargo.toml")):
        package = tomllib.loads(manifest.read_text(encoding="utf-8"))["package"]
        copies.append((package["name"], package["version"]))
    sys.stdout.write(with_copies((REPO / "Cargo.lock").read_text(encoding="utf-8"), copies))


if __name__ == "__main__":
    main()
