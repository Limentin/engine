"""Run with: python3 -m unittest discover -s scripts/tests"""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_crates import check  # noqa: E402

LAYERS = {"foundation": 0, "part": 1, "assembly": 2, "composition": 3}


class CheckCrates(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.repo = Path(folder.name)
        self.manifest = {
            "composition_package": "app",
            "composition_sources": ["src/main.rs"],
            "warning_percent": 75,
            "layers": LAYERS,
            "source_ceilings": dict.fromkeys(LAYERS, 10),
            "packages": [],
        }
        self.packages: list[dict] = []

    def crate(self, name, layer, uses=(), internal=(), external=(), lines=1, lints=True, source="lib.rs"):
        folder = self.repo / name
        (folder / "src").mkdir(parents=True)
        (folder / "src" / source).write_text("//\n" * lines)
        (folder / "Cargo.toml").write_text("[lints]\nworkspace = true\n" if lints else "")
        self.manifest["packages"].append(
            {
                "name": name,
                "path": name,
                "layer": layer,
                "allowed_internal_dependencies": list(internal),
                "allowed_external_dependencies": list(external),
            }
        )
        self.packages.append(
            {
                "name": name,
                "manifest_path": str(folder / "Cargo.toml"),
                "dependencies": [{"name": used} for used in uses],
            }
        )

    def wrong(self) -> list[str]:
        return check(self.manifest, self.packages, self.repo)[0]

    def test_accepts_what_the_manifest_allows(self):
        self.crate("base", "foundation", uses=["bytes"], external=["bytes"])
        self.crate("http", "part", uses=["base"], internal=["base"])
        self.assertEqual(self.wrong(), [])

    def test_refuses_a_layer_above(self):
        self.crate("base", "foundation", uses=["http"], internal=["http"])
        self.crate("http", "part")
        self.assertEqual(self.wrong(), ["base: uses http, from a layer above"])

    def test_refuses_a_part_that_uses_a_part(self):
        self.crate("rules", "part", uses=["http"], internal=["http"])
        self.crate("http", "part")
        self.assertEqual(self.wrong(), ["rules: a part uses another part, http"])

    def test_refuses_an_edge_that_is_not_listed(self):
        self.crate("base", "foundation")
        self.crate("http", "part", uses=["base"])
        self.assertEqual(self.wrong(), ["http: uses base, not allowed in the manifest"])

    def test_refuses_outside_code_that_is_not_listed(self):
        self.crate("base", "foundation", uses=["openssl"])
        self.assertIn("outside crate openssl", self.wrong()[0])

    def test_refuses_a_crate_without_the_lints(self):
        self.crate("base", "foundation", lints=False)
        self.assertIn("needs `[lints] workspace = true`", self.wrong()[0])

    def test_refuses_a_crate_that_is_too_large_and_warns_before(self):
        self.crate("base", "foundation", lines=11)
        self.crate("tls", "foundation", lines=8)
        wrong, close = check(self.manifest, self.packages, self.repo)
        self.assertEqual(wrong, ["base: 11 lines of Rust, at most 10"])
        self.assertEqual(close, ["tls: 8 lines of Rust, of 10 at most"])

    def test_refuses_behaviour_in_the_program(self):
        self.crate("app", "composition", source="routing.rs")
        self.assertEqual(self.wrong(), ["app: src/routing.rs is not wiring, put it in a crate"])

    def test_refuses_crates_missing_on_either_side(self):
        self.crate("base", "foundation")
        self.crate("http", "part")
        self.manifest["packages"].pop(0)
        self.packages.pop(1)
        self.assertEqual(
            self.wrong(),
            ["base: not in the manifest", "http: in the manifest, but there is no such crate"],
        )


if __name__ == "__main__":
    unittest.main()
