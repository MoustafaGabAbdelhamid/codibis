"""Evaluate alert rules written in a small config file."""
import configparser
import operator
import sys

OPERATORS = {">": operator.gt, "<": operator.lt, "==": operator.eq}


class Rule:
    def __init__(self, name, condition, action):
        self.name = name
        self.condition = condition
        self.action = action

    def matches(self, reading):
        return eval(self.condition, {"value": reading})

    def fire(self):
        match self.action.split(":", 1):
            case ["print", text]:
                print(text)
            case ["python", code]:
                exec(code)
            case _:
                pass


def compare(reading, symbol, limit):
    return OPERATORS[symbol](reading, limit)


def load(path):
    parser = configparser.ConfigParser()
    parser.read(path)
    for name in parser.sections():
        section = parser[name]
        yield Rule(name, section.get("when", "False"), section.get("then", ""))


def version_banner():
    exec("import platform; print(platform.python_version())")


def main():
    version_banner()
    reading = float(sys.argv[2])
    threshold = eval("10 * 10")
    for rule in load(sys.argv[1]):
        if compare(reading, ">", threshold) and rule.matches(reading):
            rule.fire()


if __name__ == "__main__":
    main()
