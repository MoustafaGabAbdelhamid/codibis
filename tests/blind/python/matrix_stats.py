"""Homework 3: matrix statistics. No external input besides a file of numbers."""
import argparse
import math
import random


def make_matrix(rows, cols, seed=1):
    rng = random.Random(seed)
    return [[rng.random() for _ in range(cols)] for _ in range(rows)]


def column(matrix, index):
    return [row[index] for row in matrix]


def mean(values):
    return sum(values) / len(values)


def stdev(values):
    m = mean(values)
    return math.sqrt(sum((v - m) ** 2 for v in values) / len(values))


def read_numbers(path):
    with open(path) as fh:
        return [float(x) for x in fh.read().split()]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows", type=int, default=5)
    parser.add_argument("--cols", type=int, default=4)
    args = parser.parse_args()
    matrix = make_matrix(args.rows, args.cols)
    for i in range(args.cols):
        col = column(matrix, i)
        print(i, mean(col), stdev(col))


if __name__ == "__main__":
    main()
