"""The answer of the model is only accepted if it is a plain number."""

PROMPT = "Answer with one number only: {question}"


def solve(model, question):
    answer = model.complete(PROMPT.format(question=question))
    return float(answer.strip())
