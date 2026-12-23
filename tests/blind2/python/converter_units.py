"""Unit conversion for a recipe site. Nothing here talks to a shell or a database."""
from dataclasses import dataclass
from enum import Enum


class Unit(Enum):
    GRAM = 1.0
    OUNCE = 28.3495
    POUND = 453.592


@dataclass
class Ingredient:
    name: str
    amount: float
    unit: Unit

    def grams(self) -> float:
        return self.amount * self.unit.value

    def to(self, unit: Unit) -> "Ingredient":
        return Ingredient(self.name, self.grams() / unit.value, unit)


def scale(ingredients, factor: float):
    for item in ingredients:
        yield Ingredient(item.name, item.amount * factor, item.unit)


def label(item: Ingredient) -> str:
    match item.unit:
        case Unit.GRAM:
            suffix = "g"
        case Unit.OUNCE:
            suffix = "oz"
        case _:
            suffix = "lb"
    return f"{item.amount:.1f} {suffix} {item.name}"


HELP = "Type a quantity; formulas are not passed to eval() or a shell."
