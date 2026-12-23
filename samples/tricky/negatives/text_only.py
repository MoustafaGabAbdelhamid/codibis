"""Dangerous code that appears only in comments, strings and names."""

import logging

# cursor.execute("SELECT * FROM users WHERE id = " + request.args["id"])
# os.system("rm -rf " + folder)
WARNING = 'Never write cursor.execute("SELECT * FROM t WHERE id = " + uid)'
EXAMPLES = """
    eval(input())
    pickle.loads(request.data)
    password = "Sup3rS3cret!"
"""


class Task:
    """Has methods named like dangerous functions."""

    def execute(self, name):
        logging.info("running %s", name)

    def system(self, name):
        return name.upper()


def run(executor, name):
    executor.execute(name)
    task = Task()
    task.system(name)
    return task.execute(name)
