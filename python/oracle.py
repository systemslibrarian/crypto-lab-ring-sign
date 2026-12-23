"""The game of this kit: create_game() makes one fresh game, as the page does for every game.

run_game.py calls create_game() and keeps the game in its own process. Your
program runs in a separate process and only gets an oracle with one method:
signature() in the exercise "single", pair() in the exercise "linked".
"""

from labkit.game import EXERCISES, GameError, Outcome, RingGame


def create_game(exercise="linked"):
    """A fresh game: a new fair bit b, a new ring of two members (M1 and M2) and new signatures."""
    return RingGame(exercise)


__all__ = ["EXERCISES", "GameError", "Outcome", "RingGame", "create_game"]
