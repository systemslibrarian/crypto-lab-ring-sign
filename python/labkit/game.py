import copy
import json
import secrets
from pathlib import Path


_VECTORS = json.loads((Path(__file__).parent.parent / "fixtures" / "vectors.json").read_text())


class RingGame:
    def __init__(self, exercise="linked", bit=None):
        if exercise not in ("single", "linked"):
            raise ValueError("exercise must be single or linked")
        if bit is None:
            bit = secrets.randbelow(2)
        if type(bit) is not int or bit not in (0, 1):
            raise TypeError("bit must be exact integer 0 or 1")
        self.exercise = exercise
        self.bit = bit
        self.calls = 0
        self.closed = False
        self.failure = None

    def _check(self):
        if self.failure is not None:
            raise self.failure
        if self.closed:
            raise RuntimeError("This game is already closed.")

    def _call(self, method):
        self._check()
        if self.calls >= 1:
            self.failure = RuntimeError(f"{method} may be called once.")
            raise self.failure
        self.calls += 1

    def signature(self):
        if self.exercise != "single":
            raise AttributeError("This exercise offers pair(), not signature().")
        self._call("signature")
        return copy.deepcopy(_VECTORS[f"single_{self.bit}"])

    def pair(self):
        if self.exercise != "linked":
            raise AttributeError("This exercise offers signature(), not pair().")
        self._call("pair")
        challenge = _VECTORS["linked_same" if self.bit == 0 else "linked_different"]
        return {"reference": copy.deepcopy(_VECTORS["reference"]), "challenge": copy.deepcopy(challenge)}

    def finish(self, answer):
        self._check()
        if type(answer) is not int or answer not in (0, 1):
            self.failure = TypeError("Return exactly integer 0 or 1.")
            raise self.failure
        self.closed = True
        return answer == self.bit
