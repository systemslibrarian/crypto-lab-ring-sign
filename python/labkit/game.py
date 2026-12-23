"""The two games of the Challenge, with the same rules, texts and order of checks as the page
(src/ring-challenge.ts).

run_game.py keeps every game in its own process. Your program runs in a separate
process and only sees the one oracle method of its exercise.
"""

import secrets

from . import lsag

EXERCISES = ("single", "linked")
METHOD = {"single": "signature", "linked": "pair"}
MESSAGES = {
    "single": "challenge: single transcript",
    "reference": "challenge: reference spend",
    "comparison": "challenge: comparison spend",
}
ANSWER = "Return exactly integer 0 or 1."
CLOSED = "This game is already closed."
TITLES = {True: "Correct guess", False: "Wrong guess"}


class GameError(Exception):
    """A broken rule. As on the page, it ends the game: it is an error, never a win or a loss."""


class Outcome:
    """The result of one finished game."""

    def __init__(self, won, title, detail, bit, guess, queries):
        self.won, self.title, self.detail = won, title, detail
        self.bit, self.guess, self.queries = bit, guess, queries


def detail(exercise, guess, bit):
    """The sentence the page shows under the result of a game."""
    if exercise == "single":
        return f"Your guess was {guess}; the hidden signer was {'M1' if bit == 0 else 'M2'} (b = {bit})."
    signer = 'M1, the same key as pair["reference"]' if bit == 0 else "M2, the other key"
    return f'Your guess was {guess}; pair["challenge"] was signed by {signer} (b = {bit}).'


class RingGame:
    """One fresh game: a fair bit b, a new ring of two members and verified LSAG signatures.

    `token_bytes` and `randbelow` are the sources of randomness; tests may pass fixed ones.
    """

    def __init__(self, exercise="linked", token_bytes=secrets.token_bytes, randbelow=secrets.randbelow):
        if exercise not in EXERCISES:
            raise ValueError(f"exercise must be one of {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._bit = token_bytes(1)[0] & 1
        members = lsag.generate_ring_members(2, token_bytes)
        if exercise == "single":
            self._reply = lsag.sign(MESSAGES["single"], members, self._bit, randbelow)
            signatures = [self._reply]
        else:
            reference = lsag.sign(MESSAGES["reference"], members, 0, randbelow)
            challenge = lsag.sign(MESSAGES["comparison"], members, self._bit, randbelow)
            if (reference["keyImageHex"] == challenge["keyImageHex"]) != (self._bit == 0):
                raise RuntimeError("Generated signatures do not match the hidden link class.")
            self._reply = {"reference": reference, "challenge": challenge}
            signatures = [reference, challenge]
        for signature in signatures:
            if not lsag.verify(signature["message"], signature):
                raise RuntimeError("Challenge generation produced an invalid LSAG transcript.")
        self._calls = 0
        self._closed = False
        self._failure = None
        self._queries = []

    @property
    def methods(self):
        """The one oracle method of this exercise."""
        return (METHOD[self._exercise],)

    def _fail(self, error):
        if self._failure is None:
            self._failure = error
        raise self._failure

    def _check_open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError(CLOSED)

    def call(self, method, argument=None):
        """oracle.<method>() as the page answers it. No argument arrives as None or []."""
        if method not in self.methods:
            raise GameError(f"The oracle has no method {method!r}. This game offers: {', '.join(self.methods)}.")
        self._check_open()
        if not (argument is None or (type(argument) is list and not argument)):
            self._fail(GameError(f"{method} takes no argument."))
        if self._calls >= 1:
            self._fail(GameError(f"{method} may be called once."))
        self._calls += 1
        self._queries.append({
            "method": method,
            "input": "none",
            "output": "one verified signature (ring of 2)" if method == "signature" else "two verified signatures (ring of 2)",
        })
        return _copy(self._reply)

    def finish(self, answer):
        """Score the answer and close the game."""
        self._check_open()
        if type(answer) is not int or answer not in (0, 1):
            self._fail(GameError(ANSWER))
        self._closed = True
        won = answer == self._bit
        return Outcome(won, TITLES[won], detail(self._exercise, answer, self._bit), self._bit, answer,
                       [dict(query) for query in self._queries])


def _copy(value):
    """A deep copy of plain dicts, lists and strings."""
    if isinstance(value, dict):
        return {key: _copy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_copy(item) for item in value]
    return value
