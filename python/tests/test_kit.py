"""Tests of the take-home kit: the same construction, rules, texts and results as the page.

Run them with:  python3 -m unittest discover -s tests
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import run_game  # noqa: E402
from labkit import game as kit  # noqa: E402
from labkit import helpers, lsag  # noqa: E402
from labkit.game import GameError, RingGame  # noqa: E402
from oracle import EXERCISES, create_game  # noqa: E402

FIXTURES = ROOT / "fixtures"
VECTORS = json.loads((FIXTURES / "vectors.json").read_text(encoding="utf-8"))
MESSAGES = json.loads((FIXTURES / "messages.json").read_text(encoding="utf-8"))
KIT_SIGNATURE = json.loads((FIXTURES / "kit-signature.json").read_text(encoding="utf-8"))
BROWSER_VIEWS = ("single_0", "single_1", "reference", "linked_same", "linked_different")

# RFC 8032, Section 7.1, TEST 1 to TEST 3: secret key (seed) and public key.
RFC8032 = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"),
]
# RFC 9380, Appendix J.5.1 (edwards25519_XMD:SHA-512_ELL2_RO_): msg, u[0], u[1], P.x, P.y.
RFC9380_DST = b"QUUX-V01-CS02-with-edwards25519_XMD:SHA-512_ELL2_RO_"
RFC9380 = [
    (b"", "03fef4813c8cb5f98c6eef88fae174e6e7d5380de2b007799ac7ee712d203f3a", "780bdddd137290c8f589dc687795aafae35f6b674668d92bf92ae793e6a60c75",
     "3c3da6925a3c3c268448dcabb47ccde5439559d9599646a8260e47b1e4822fc6", "09a6c8561a0b22bef63124c588ce4c62ea83a3c899763af26d795302e115dc21"),
    (b"abc", "5081955c4141e4e7d02ec0e36becffaa1934df4d7a270f70679c78f9bd57c227", "005bdc17a9b378b6272573a31b04361f21c371b256252ae5463119aa0b925b76",
     "608040b42285cc0d72cbb3985c6b04c935370c7361f4b7fbdb1ae7f8c1a8ecad", "1a8395b88338f22e435bbd301183e7f20a5f9de643f11882fb237f88268a5531"),
]
SEED_1, SEED_2 = (bytes.fromhex(seed) for seed, _ in RFC8032[:2])


class Entropy:
    """Fixed draws in the order the game makes them: the bit byte, then one 32-byte seed per member."""

    def __init__(self, bit, seeds=(SEED_1, SEED_2)):
        self.draws = iter([bytes([bit]), *seeds])

    def __call__(self, size):
        value = next(self.draws)
        if len(value) != size:
            raise AssertionError(f"expected {size} random bytes, got {len(value)}")
        return value


def fixed_game(exercise, bit):
    return RingGame(exercise, Entropy(bit))


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def play(source, game, time_limit=run_game.TIME_LIMIT):
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game)


def play_all(source, games):
    """Several games with one separate process, as in a batch."""
    with run_game.Runner(source) as runner:
        return [runner.play(game) for game in games]


def stopped(source, game, time_limit=run_game.TIME_LIMIT):
    try:
        play(source, game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


def program(body):
    return "def adversary(oracle) -> int:\n" + "".join(f"    {line}\n" for line in body.splitlines())


def affine(point):
    z = pow(point[2], lsag.P - 2, lsag.P)
    return point[0] * z % lsag.P, point[1] * z % lsag.P


def key_image(seed):
    """x * H_p(P) for the member with this seed, computed from RFC 8032 key generation."""
    x = lsag.secret_scalar_from_seed(seed)
    return lsag.encode_point(lsag.point_mul(x, lsag.hash_point(lsag.point_mul(x, lsag.BASE)))).hex()


class Construction(unittest.TestCase):
    def test_ed25519_keys_match_rfc_8032(self):
        for seed, public in RFC8032:
            self.assertEqual(lsag.public_key_from_seed(bytes.fromhex(seed)).hex(), public)

    def test_hash_to_curve_matches_rfc_9380(self):
        for message, u0, u1, x, y in RFC9380:
            self.assertEqual(lsag.hash_to_field(message, RFC9380_DST), [int(u0, 16), int(u1, 16)])
            self.assertEqual(affine(lsag.hash_to_curve(message, RFC9380_DST)), (int(x, 16), int(y, 16)))

    def test_the_page_signatures_verify_here(self):
        for name in BROWSER_VIEWS:
            view = VECTORS[name]
            self.assertEqual(sorted(view), ["c0Hex", "keyImageHex", "message", "responsesHex", "ring"])
            self.assertEqual(len(view["ring"]), 2, name)
            self.assertEqual(len(view["responsesHex"]), 2, name)
            self.assertTrue(lsag.verify(view["message"], view), name)

    def test_changed_or_malformed_signatures_do_not_verify(self):
        view = VECTORS["reference"]
        c0 = int(view["c0Hex"], 16)
        changes = [
            {"c0Hex": format(c0 - 1, "064x")},
            {"c0Hex": format(c0 + lsag.ORDER, "064x")},           # the same number, not canonical
            {"c0Hex": view["c0Hex"].upper()},
            {"responsesHex": view["responsesHex"][:1]},
            {"responsesHex": list(reversed(view["responsesHex"]))},
            {"keyImageHex": VECTORS["single_1"]["keyImageHex"]},
            {"keyImageHex": "01" + "00" * 31},                    # the neutral point
            {"ring": list(reversed(view["ring"]))},
            {"ring": [view["ring"][0], view["ring"][0]]},
            {"message": "another message"},
            {"ring": None},
        ]
        for change in changes:
            self.assertFalse(lsag.verify(change.get("message", view["message"]), {**view, **change}), change)
        self.assertFalse(lsag.verify("another message", view))

    def test_a_kit_signature_is_the_pinned_one_that_the_page_verifies(self):
        # src/ring-challenge.test.ts verifies the same pinned signature with the page's verifyLsag.
        seeds = iter(bytes.fromhex(seed) for seed in KIT_SIGNATURE["seeds"])
        members = lsag.generate_ring_members(2, lambda size: next(seeds))
        self.assertEqual([m["publicKeyHex"] for m in members], [public for _, public in RFC8032[:2]])
        draws = iter(int(value, 16) for value in KIT_SIGNATURE["randbelow"])
        made = lsag.sign(KIT_SIGNATURE["signature"]["message"], members, KIT_SIGNATURE["signer"], lambda n: next(draws))
        self.assertEqual(made, KIT_SIGNATURE["signature"])
        self.assertEqual(made["keyImageHex"], key_image(SEED_2))

    def test_the_key_image_is_the_signers_and_does_not_depend_on_the_signature(self):
        for exercise, bit in (("single", 0), ("single", 1)):
            view = fixed_game(exercise, bit).call("signature")
            self.assertEqual(view["keyImageHex"], key_image([SEED_1, SEED_2][bit]))
            self.assertTrue(lsag.verify(view["message"], view))


class GameRules(unittest.TestCase):
    def test_constants_and_methods_match_the_page(self):
        self.assertEqual(EXERCISES, ("single", "linked"))
        self.assertEqual(kit.ANSWER, MESSAGES["answer"])
        self.assertEqual(kit.CLOSED, MESSAGES["closed"])
        for exercise in EXERCISES:
            self.assertEqual(list(create_game(exercise).methods), MESSAGES["methods"][exercise])
        self.assertEqual((run_game.TIME_LIMIT, run_game.MAX_TRIALS, run_game.DEFAULT_TRIALS), (4.0, 500, 50))
        with self.assertRaises(ValueError):
            create_game("both")

    def test_the_bit_picks_the_signer_and_the_link(self):
        for bit in (0, 1):
            single = fixed_game("single", bit).call("signature")
            self.assertEqual(single["message"], "challenge: single transcript")
            self.assertEqual([m["id"] for m in single["ring"]], ["M1", "M2"])
            self.assertEqual([m["publicKeyHex"] for m in single["ring"]], [public for _, public in RFC8032[:2]])
            pair = fixed_game("linked", bit).call("pair")
            self.assertEqual(sorted(pair), ["challenge", "reference"])
            self.assertEqual(pair["reference"]["keyImageHex"], key_image(SEED_1))
            self.assertEqual(pair["challenge"]["keyImageHex"], key_image([SEED_1, SEED_2][bit]))
            self.assertEqual((pair["reference"]["message"], pair["challenge"]["message"]),
                             ("challenge: reference spend", "challenge: comparison spend"))
            for view in pair.values():
                self.assertTrue(lsag.verify(view["message"], view))
                self.assertNotIn("signerIndex", view)

    def test_every_game_is_fresh(self):
        views = [create_game("single").call("signature") for _ in range(3)]
        self.assertEqual(len({view["ring"][0]["publicKeyHex"] for view in views}), 3)
        self.assertEqual(len({view["c0Hex"] for view in views}), 3)
        # The bit is the low bit of one byte from secrets.token_bytes, as on the page.
        defaults = RingGame.__init__.__defaults__
        self.assertEqual(defaults[1:], (kit.secrets.token_bytes, kit.secrets.randbelow))
        self.assertEqual([RingGame("single", Entropy(byte))._bit for byte in (2, 3, 254, 255)], [0, 1, 0, 1])
        # The same keys and bit still give a new signature: the signing randomness is fresh.
        first, second = fixed_game("single", 0).call("signature"), fixed_game("single", 0).call("signature")
        self.assertEqual(first["keyImageHex"], second["keyImageHex"])
        self.assertNotEqual(first["c0Hex"], second["c0Hex"])

    def test_no_argument_means_none_or_an_empty_list(self):
        for argument in (None, []):
            self.assertIn("reference", fixed_game("linked", 0).call("pair", argument))
        refused = [(argument, "single", "signature") for argument in (1, 0, "", [0], {}, False, b"")]
        for argument, exercise, method in refused + [(1, "linked", "pair"), ([None], "linked", "pair")]:
            game = fixed_game(exercise, 1)
            with self.assertRaises(GameError) as caught:
                game.call(method, argument)
            self.assertEqual(str(caught.exception), MESSAGES["noArgument"][method], repr(argument))
            with self.assertRaises(GameError):  # the first broken rule ends the game
                game.call(method)
            with self.assertRaises(GameError):
                game.finish(1)

    def test_one_call_then_a_sticky_refusal(self):
        for exercise, method in (("single", "signature"), ("linked", "pair")):
            game = fixed_game(exercise, 0)
            game.call(method)
            with self.assertRaises(GameError) as caught:
                game.call(method)
            self.assertEqual(str(caught.exception), MESSAGES["once"][method])
            with self.assertRaises(GameError) as again:
                game.finish(0)
            self.assertEqual(str(again.exception), MESSAGES["once"][method])
        with self.assertRaisesRegex(GameError, "This game offers: pair"):
            fixed_game("linked", 0).call("signature")

    def test_answers_and_closing(self):
        for answer in (True, False, 2, -1, "0", None, 1.0, [1]):
            game = fixed_game("single", 1)
            with self.assertRaises(GameError) as caught:
                game.finish(answer)
            self.assertEqual(str(caught.exception), MESSAGES["answer"], repr(answer))
        game = fixed_game("single", 1)
        self.assertTrue(game.finish(1).won)
        for late in (lambda: game.finish(1), lambda: game.call("signature")):
            with self.assertRaises(GameError) as caught:
                late()
            self.assertEqual(str(caught.exception), MESSAGES["closed"])

    def test_result_texts_and_record(self):
        for exercise, method in (("single", "signature"), ("linked", "pair")):
            for bit in (0, 1):
                for guess in (0, 1):
                    game = fixed_game(exercise, bit)
                    game.call(method)
                    outcome = game.finish(guess)
                    self.assertEqual((outcome.won, outcome.bit, outcome.guess), (guess == bit, bit, guess))
                    self.assertEqual(outcome.title, MESSAGES["titles"]["won" if guess == bit else "lost"])
                    self.assertEqual(outcome.detail, MESSAGES["details"][exercise][f"guess {guess}, b = {bit}"])
                    self.assertEqual(outcome.queries, [MESSAGES["queries"][method]])


class Runner(unittest.TestCase):
    def test_solutions_starters_and_control(self):
        self.assertEqual([o.won for o in play_all(read("solutions/linked.py"), [fixed_game("linked", bit) for bit in (0, 1)])], [True, True])
        for name, exercise in (("starters/single.py", "single"), ("solutions/single.py", "single"), ("starters/linked.py", "linked")):
            self.assertEqual([o.guess for o in play_all(read(name), [fixed_game(exercise, bit) for bit in (0, 1)])], [0, 0])
        for name in ("starters/single.py", "starters/linked.py"):
            self.assertIn("# TODO", read(name))
            self.assertNotIn("keyImageHex ==", read(name))
        # The control: the solution with its key idea removed compares c0, which always differs.
        control = read("solutions/linked.py").replace('["keyImageHex"]', '["c0Hex"]')
        self.assertNotEqual(control, read("solutions/linked.py"))
        self.assertEqual([o.guess for o in play_all(control, [fixed_game("linked", bit) for bit in (0, 1)])], [1, 1])

    def test_the_program_gets_only_its_one_method(self):
        for body, message in [
            ("return oracle._bit", "The oracle has no method '_bit'. This game offers: signature."),
            ("return oracle.bit", "The oracle has no method 'bit'. This game offers: signature."),
            ("return oracle.finish(1)", "The oracle has no method 'finish'. This game offers: signature."),
            ("return oracle.call('signature')", "The oracle has no method 'call'. This game offers: signature."),
            ("oracle._calls = 0\nreturn 1", "The oracle is read-only."),
        ]:
            self.assertTrue(stopped(program(body), fixed_game("single", 1)).endswith(message), body)
        listing = "return 1 if dir(oracle) == ['signature'] and repr(oracle) == '<oracle: signature>' else 0"
        self.assertTrue(play(program(listing), fixed_game("single", 1)).won)

    def test_the_game_is_not_in_the_program_process(self):
        search = program(
            "import gc, sys\n"
            "for value in gc.get_objects():\n"
            "    if type(value).__name__ == 'RingGame' or (isinstance(value, dict) and isinstance(value.get('_bit'), int) and isinstance(value.get('_reply'), dict)):\n"
            "        raise RuntimeError('found the game')\n"
            "frame = sys._getframe()\n"
            "while frame is not None:\n"
            "    if any(type(v).__name__ == 'RingGame' for v in frame.f_locals.values()):\n"
            "        raise RuntimeError('found the game')\n"
            "    frame = frame.f_back\n"
            "return 1"
        )
        self.assertTrue(play(search, fixed_game("single", 1)).won)
        # The same search finds a game that does live in the program's process.
        local = search.replace("    import gc, sys\n", "    import gc, sys\n    from labkit.game import RingGame\n    here = RingGame('single')\n", 1)
        self.assertIn("found the game", stopped(local, fixed_game("single", 1)))

    def test_page_conversions(self):
        linked = 'p = oracle.pair({})\nreturn 0 if p["reference"]["keyImageHex"] == p["challenge"]["keyImageHex"] else 1'
        for argument in ("", "None", "[]"):
            self.assertTrue(play(program(linked.format(argument)), fixed_game("linked", 1)).won, argument)
        self.assertTrue(play(program("oracle.signature()\nreturn True"), fixed_game("single", 1)).won)
        self.assertTrue(play(program("oracle.signature()\nreturn False"), fixed_game("single", 0)).won)
        uses_helpers = 'p = oracle.pair()\nreturn 0 if equal(hex(p["reference"]["keyImageHex"]), hex(p["challenge"]["keyImageHex"])) else 1'
        self.assertTrue(play(program(uses_helpers), fixed_game("linked", 0)).won)
        attack = 'def attack(oracle):\n    p = oracle.pair()\n    return 0 if p["reference"]["keyImageHex"] == p["challenge"]["keyImageHex"] else 1\n'
        self.assertTrue(play(attack, fixed_game("linked", 1)).won)
        wrong_method = "try:\n    oracle.pair()\nexcept AttributeError:\n    pass\noracle.signature()\nreturn 1"
        self.assertTrue(play(program(wrong_method), fixed_game("single", 1)).won)

    def test_refusals_end_the_game_even_when_caught(self):
        cases = [
            ("single", "oracle.signature()\ntry:\n    oracle.signature()\nexcept Exception:\n    pass\nreturn 1", MESSAGES["once"]["signature"]),
            ("linked", "try:\n    oracle.pair(1)\nexcept Exception:\n    pass\nreturn 1", MESSAGES["noArgument"]["pair"]),
            ("linked", "oracle.pair(None, None)\nreturn 1", MESSAGES["noArgument"]["pair"]),
            ("single", "oracle.signature('M1')\nreturn 1", MESSAGES["noArgument"]["signature"]),
            ("single", "try:\n    oracle.signature(2 ** 60)\nexcept Exception:\n    pass\nreturn 1", "is too large to send"),
            ("single", "return 1.0", "adversary(oracle) must return the number 0 or 1."),
            ("single", "return 2", "adversary(oracle) must return the number 0 or 1."),
            ("single", "return '1'", "adversary(oracle) must return the number 0 or 1."),
            ("single", "return oracle.signature()", "adversary(oracle) must return the number 0 or 1."),
            ("single", "pass", "finished without returning anything"),
            ("single", "raise ValueError('student test failure')", "Line 2: ValueError: student test failure"),
            ("single", "raise SystemExit(0)", "SystemExit"),
        ]
        for exercise, body, message in cases:
            self.assertIn(message, stopped(program(body), fixed_game(exercise, 1)), body)

    def test_async_programs_must_await(self):
        awaited = 'async def adversary(oracle) -> int:\n    p = await oracle.pair()\n    return 0 if p["reference"]["keyImageHex"] == p["challenge"]["keyImageHex"] else 1\n'
        self.assertTrue(play(awaited, fixed_game("linked", 1)).won)
        forgot = "async def adversary(oracle) -> int:\n    oracle.pair()\n    return 1\n"
        self.assertIn("Await every oracle.pair call", stopped(forgot, fixed_game("linked", 1)))

    def test_time_limit(self):
        game = fixed_game("single", 0)
        with run_game.Runner(program("while True:\n    pass"), 0.5) as runner:
            started = time.monotonic()
            with self.assertRaises(run_game.GameStopped) as caught:
                runner.play(game)
            self.assertLess(time.monotonic() - started, 5)
        self.assertIn("took longer than 0.5 seconds", str(caught.exception))

    def test_summary_counts_both_worlds(self):
        def outcome(bit, guess):
            game = fixed_game("single", bit)
            return game.finish(guess)

        lines = run_game.summary("single", [outcome(1, 1), outcome(1, 1), outcome(0, 0), outcome(0, 1)])
        self.assertEqual(lines[0], "single: 3/4 wins, success rate 75.00%")
        self.assertTrue(lines[1].startswith("signed advantage 2 x success - 1 = +0.5000"))
        self.assertIn("bit 1: 2 games, guess 0 in 0, guess 1 in 2", lines)
        self.assertIn("bit 0: 2 games, guess 0 in 1, guess 1 in 1", lines)
        self.assertIn("signed conditional gap P(guess 1 | bit 1) - P(guess 1 | bit 0) = +0.5000", lines)

    def test_run_game_as_a_command(self):
        def command(*arguments):
            return subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), *arguments],
                capture_output=True, text=True, cwd=tempfile.gettempdir(), timeout=120,
                env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
            )

        solution = str(ROOT / "solutions" / "linked.py")
        result = command(solution, "--trials", "12")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("linked: 12/12 wins, success rate 100.00%", result.stdout)
        self.assertEqual(result.stdout.count("WIN "), 12)
        single = command(str(ROOT / "starters" / "single.py"), "--trials", "6")
        self.assertEqual(single.returncode, 0, single.stderr)
        self.assertIn("single: ", single.stdout)
        self.assertIn("guess 1 in 0", single.stdout)
        with tempfile.TemporaryDirectory() as folder:
            cheat = Path(folder) / "cheat.py"
            cheat.write_text(program("return oracle._bit"), encoding="utf-8")
            unknown = command(str(cheat), "--trials", "3")
            refused = command(str(cheat), "--exercise", "single", "--trials", "3")
        self.assertNotEqual(unknown.returncode, 0)
        self.assertIn("Add --exercise with one of: single, linked", unknown.stderr)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("game 1 stopped: Line 2: AttributeError: The oracle has no method '_bit'", refused.stdout)
        self.assertIn("never counted as a loss", refused.stdout)
        self.assertNotEqual(command(solution, "--trials", "0").returncode, 0)
        self.assertNotEqual(command(solution, "--trials", "501").returncode, 0)


class KitFiles(unittest.TestCase):
    def test_helpers_are_the_shared_runner_copy(self):
        shared = ROOT.parent / "node_modules" / "crypto-lab-hidden-bit" / "python" / "labkit" / "helpers.py"
        if not shared.exists():
            self.skipTest("the shared component is not installed next to this kit")
        self.assertEqual(hashlib.sha256(read("labkit/helpers.py").encode()).hexdigest(),
                         hashlib.sha256(shared.read_text(encoding="utf-8").encode()).hexdigest())
        self.assertEqual(helpers.hex("00ff"), b"\x00\xff")

    def test_readme_names_every_rule(self):
        text = read("README.md")
        for fact in ("signature()", "pair()", 'pair["reference"]', 'pair["challenge"]', "M1", "M2",
                     "once", "no argument", "4 seconds", "50", "500", "never counted as a loss"):
            self.assertIn(fact, text)


if __name__ == "__main__":
    unittest.main()
