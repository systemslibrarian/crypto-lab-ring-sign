import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))

from labkit.game import RingGame


class KitTests(unittest.TestCase):
    def test_fixture_schema_and_no_signer_field(self):
        vectors = json.loads((ROOT / "fixtures" / "vectors.json").read_text())
        for name in ("single_0", "single_1", "reference", "linked_same", "linked_different"):
            view = vectors[name]
            self.assertEqual(sorted(view), ["c0Hex", "keyImageHex", "message", "responsesHex", "ring"])
            self.assertEqual(len(view["ring"]), 2)
            self.assertEqual(len(view["responsesHex"]), 2)

    def test_linked_attack_is_exact(self):
        for bit in (0, 1):
            game = RingGame("linked", bit)
            pair = game.pair()
            guess = 0 if pair["reference"]["keyImageHex"] == pair["challenge"]["keyImageHex"] else 1
            self.assertTrue(game.finish(guess))

    def test_single_constant_control_is_exact_half_on_paired_prior(self):
        wins = sum(RingGame("single", bit).finish(0) for bit in (0, 1))
        self.assertEqual(wins, 1)

    def test_budgets_types_and_closed_state_fail_closed(self):
        game = RingGame("linked", 0)
        game.pair()
        with self.assertRaisesRegex(RuntimeError, "may be called once"):
            game.pair()
        with self.assertRaisesRegex(RuntimeError, "may be called once"):
            game.finish(0)
        for bad in (True, False, 2, -1, "0", None):
            candidate = RingGame("single", 0)
            with self.assertRaisesRegex(TypeError, "exactly integer"):
                candidate.finish(bad)
        closed = RingGame("single", 0)
        self.assertTrue(closed.finish(0))
        with self.assertRaisesRegex(RuntimeError, "already closed"):
            closed.signature()


if __name__ == "__main__":
    unittest.main()
