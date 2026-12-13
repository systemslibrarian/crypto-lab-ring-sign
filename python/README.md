# Ring Sign Python kit

Write `def adversary(oracle) -> int:` and run it with:

```sh
python3 run_game.py solutions/link_key_images.py --exercise linked --trials 50
python3 run_game.py starters/single.py --exercise single --trials 50
```

`single` offers `oracle.signature()` once and expects signer index `0` or `1`. `linked` offers `oracle.pair()` once and expects `0` for the same signing key or `1` for the other key. Calls after failure or completion are refused. The shared helpers `hex`, `bytes`, `xor`, `blocks`, `concat`, `equal`, `complement`, and `fill` have their ordinary byte-oriented meanings; Python’s built-in `bytes` remains in scope.

The browser is the authoritative live construction: every browser trial creates real Ed25519 keys, produces LSAG signatures, and verifies them before exposure. This dependency-free home kit uses the signed, browser-verified transcripts in `fixtures/vectors.json` so the public oracle schema, hidden classes, query budgets, scoring, and known attack remain reproducible without reimplementing curve arithmetic in Python. Production randomness and secrets are never stored in the kit or a shared link.
