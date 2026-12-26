#!/usr/bin/env python3
"""Checks the crates against ci/crate-architecture.toml: layers, outside code, lints and sizes."""

import json
import subprocess
import sys
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def check(manifest: dict, packages: list[dict], repo: Path) -> tuple[list[str], list[str]]:
    """Returns what is wrong, and what only comes close to its limit."""
    rules = {rule["name"]: rule for rule in manifest["packages"]}
    layers = manifest["layers"]
    wrong: list[str] = []
    close: list[str] = []

    for missing in rules.keys() - {package["name"] for package in packages}:
        wrong.append(f"{missing}: in the manifest, but there is no such crate")

    for package in packages:
        name = package["name"]
        folder = Path(package["manifest_path"]).parent
        rule = rules.get(name)
        if rule is None:
            wrong.append(f"{name}: not in the manifest")
            continue
        if folder != repo / rule["path"]:
            wrong.append(f"{name}: is in {folder}, not in {rule['path']}")

        # Build and test dependencies count too.
        for used in sorted({dependency["name"] for dependency in package["dependencies"]}):
            other = rules.get(used)
            if other is None:
                if used not in rule["allowed_external_dependencies"]:
                    wrong.append(f"{name}: uses the outside crate {used}, not allowed in the manifest")
            elif rule["layer"] == other["layer"] == "part":
                wrong.append(f"{name}: a part uses another part, {used}")
            elif layers[rule["layer"]] < layers[other["layer"]]:
                wrong.append(f"{name}: uses {used}, from a layer above")
            elif used not in rule["allowed_internal_dependencies"]:
                wrong.append(f"{name}: uses {used}, not allowed in the manifest")

        sources = sorted((folder / "src").rglob("*.rs"))
        lines = sum(len(source.read_text(encoding="utf-8").splitlines()) for source in sources)
        most = manifest["source_ceilings"][rule["layer"]]
        if lines > most:
            wrong.append(f"{name}: {lines} lines of Rust, at most {most}")
        elif lines * 100 > most * manifest["warning_percent"]:
            close.append(f"{name}: {lines} lines of Rust, of {most} at most")

        if name == manifest["composition_package"]:
            for source in sources:
                path = source.relative_to(folder).as_posix()
                if path not in manifest["composition_sources"]:
                    wrong.append(f"{name}: {path} is not wiring, put it in a crate")

        lints = tomllib.loads((folder / "Cargo.toml").read_text(encoding="utf-8")).get("lints")
        if lints != {"workspace": True}:
            wrong.append(f"{name}: needs `[lints] workspace = true`, or nothing refuses `unwrap` there")

    return sorted(wrong), sorted(close)


def main() -> int:
    manifest = tomllib.loads((REPO / "ci/crate-architecture.toml").read_text(encoding="utf-8"))
    if manifest["schema_version"] != 1:
        print("ci/crate-architecture.toml: unknown schema_version")
        return 1
    metadata = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=REPO,
        check=True,
        capture_output=True,
    ).stdout
    wrong, close = check(manifest, json.loads(metadata)["packages"], REPO)
    for line in close:
        print(f"getting large: {line}")
    for line in wrong:
        print(f"wrong: {line}")
    if not wrong:
        print("crates: OK")
    return 1 if wrong else 0


if __name__ == "__main__":
    raise SystemExit(main())
