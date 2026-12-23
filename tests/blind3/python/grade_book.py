import csv
import sqlite3


class GradeReport:
    def __init__(self, path, course):
        self.conn = sqlite3.connect(path)
        self.course = course

    def students(self):
        query = "SELECT name, mark FROM grades WHERE course = '%s'" % self.course
        return self.conn.execute(query).fetchall()

    def average(self):
        cur = self.conn.execute("SELECT AVG(mark) FROM grades WHERE course = ?", (self.course,))
        return cur.fetchone()[0]

    def export(self, filename):
        with open("reports/" + filename, "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerows(self.students())

    def passed(self, limit):
        limit = int(limit)
        return self.conn.execute("SELECT name FROM grades WHERE mark >= %d" % limit).fetchall()


def main():
    course = input("Course code: ")
    report = GradeReport("school.db", course)
    print(report.average())
    target = input("Save as: ")
    report.export(target)
    threshold = input("Pass mark: ")
    for row in report.passed(threshold):
        print(row[0])
    bonus = input("Bonus formula (for example mark + 5): ")
    for name, mark in report.students():
        print(name, eval(bonus, {"mark": mark}))


if __name__ == "__main__":
    main()
