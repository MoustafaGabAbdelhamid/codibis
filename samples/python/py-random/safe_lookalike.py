"""Random numbers that nobody gains anything from guessing."""

import random


def roll_dice():
    return random.randint(1, 6)


def shuffled(questions):
    return random.sample(questions, len(questions))
