"""Console seat picker for the drama club."""
import json
import subprocess

ROWS = 8
SEATS = 12


def empty_hall():
    return [[False] * SEATS for _ in range(ROWS)]


def book(hall, row, seat):
    if not (0 <= row < ROWS and 0 <= seat < SEATS):
        return False
    if hall[row][seat]:
        return False
    hall[row][seat] = True
    return True


def show(hall):
    subprocess.run("clear", shell=True)
    for row in hall:
        print("".join("X" if taken else "." for taken in row))


def save(hall):
    with open("hall.json", "w", encoding="utf-8") as handle:
        json.dump(hall, handle)


def load():
    with open("hall.json", encoding="utf-8") as handle:
        return json.load(handle)


def main():
    hall = empty_hall()
    while True:
        show(hall)
        answer = input("row seat (q to quit): ")
        if answer == "q":
            break
        row, seat = (int(part) for part in answer.split())
        book(hall, row, seat)
    save(hall)


if __name__ == "__main__":
    main()
