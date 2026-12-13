from labkit.game import RingGame


def new_game(exercise="linked", bit=None):
    """Create the same public exercise contract used by the browser Challenge."""
    return RingGame(exercise=exercise, bit=bit)
