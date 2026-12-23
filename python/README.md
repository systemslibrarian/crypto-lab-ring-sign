# Ring Sign Challenge: the take-home Python kit

This kit runs the two games of the page's Challenge on your own computer. It needs Python 3.10 or newer and nothing else.

## Start here

```sh
python3 run_game.py starters/single.py
python3 run_game.py starters/linked.py
```

Open a starter, write your program where it says `# TODO`, and run it again. `run_game.py` plays 50 fresh games (choose 1 to 500 with `--trials 100`) and prints your success rate. The exercise comes from the file name (`single.py` or `linked.py`); for another file name, add `--exercise single` or `--exercise linked`.

## The two exercises

Every game makes a new ring of two members, M1 and M2, with fresh Ed25519 keys, and picks a hidden bit b with a fair coin. The lab signs with LSAG, the ring signature of the page's exhibits, and verifies every signature before your program gets it. Each signature is a dict with what a verifier sees: `ring` (M1 and M2, each with `id` and `publicKeyHex`), `c0Hex`, `responsesHex`, `keyImageHex` and `message`. It never contains the signer index.

- **single** (one signature: who signed?). `oracle.signature()` returns one signature. M1 signed it if b = 0, and M2 signed it if b = 1. Return 0 for M1 or 1 for M2.
- **linked** (two signatures: same key?). `oracle.pair()` returns a dict with two signatures on different messages: `pair["reference"]`, signed by M1, and `pair["challenge"]`, signed by M1 if b = 0 or by M2 if b = 1. Return 0 if the same key signed both, or 1 if M2 signed `pair["challenge"]`.

Write `def adversary(oracle) -> int:`. You win a game when your answer equals b. A constant answer wins about half of the games.

## Rules (the same as on the page)

- Call the oracle once per game, with no argument. A second call or an argument is a broken rule.
- Return the number 0 or 1 (`True` and `False` count as 1 and 0).
- Each game may take at most 4 seconds.
- The first broken rule, an error in your program or a game that is too slow ends that game and the whole batch, even when your program catches the error. It is never counted as a loss.
- Your program runs in a separate Python process. Its `oracle` has the one method of the exercise and nothing else; the keys and b stay in the other process. Every game runs your file again from the start.
- The page's helpers are in scope: `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and `fill` (see `labkit/helpers.py`).

## What is in the kit

- `run_game.py`: plays the games and prints the same numbers as the page.
- `starters/`: the page's starters. `solutions/`: the page's worked programs. Try your own program first.
- `oracle.py` and `labkit/game.py`: the game, with the page's rules and texts.
- `labkit/lsag.py`: the lab's LSAG in plain Python, for this classroom game only. It makes and verifies the same signatures as the page: the tests check it against RFC 8032 and RFC 9380 test vectors and verify the signatures in `fixtures/vectors.json`, and the page's tests verify a signature made by this file.
- `fixtures/`: signatures that the page's verifier accepts (`vectors.json`), one made by this kit (`kit-signature.json`) and the game's texts (`messages.json`).
- `tests/test_kit.py`: run `python3 -m unittest discover -s tests` in this folder.
