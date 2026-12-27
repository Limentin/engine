import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lock_with_copies import SOURCE, with_copies

LOCK = '[[package]]\nname = "quinn"\nversion = "0.11.12"\ndependencies = [\n "bytes",\n]\n'


class Copies(unittest.TestCase):
    def test_a_copy_gets_a_source_once(self) -> None:
        once = with_copies(LOCK, [("quinn", "0.11.12")])
        self.assertIn(f'version = "0.11.12"\n{SOURCE}\ndependencies', once)
        self.assertEqual(with_copies(once, [("quinn", "0.11.12")]), once)

    def test_a_copy_that_is_missing_is_a_mistake(self) -> None:
        with self.assertRaises(ValueError):
            with_copies(LOCK, [("quinn", "0.11.13")])


if __name__ == "__main__":
    unittest.main()
