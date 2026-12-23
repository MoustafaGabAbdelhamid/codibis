"""Shapes for the drawing exercise."""
from dataclasses import dataclass
import math

# TODO: never eval() a formula typed by the user here


@dataclass
class Circle:
    radius: float

    def area(self):
        return math.pi * self.radius ** 2


@dataclass
class Rectangle:
    width: float
    height: float

    def area(self):
        return self.width * self.height


def total_area(shapes):
    return sum(shape.area() for shape in shapes)


def largest(shapes):
    return max(shapes, key=lambda s: s.area())


def describe(shape):
    warning = "do not call os.system() or pickle.loads() on shape names"
    return f"{type(shape).__name__}: {shape.area():.2f}", warning
