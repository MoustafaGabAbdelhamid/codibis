"""Pattern behind CVE-2023-29374 (LangChain up to 0.0.131, LLMMathChain).

The answer of a language model was run as Python, so a crafted question could
run code. Our own small example of the pattern, not code from the project.
"""

PROMPT = "Write one Python expression that answers: {question}"


def solve(model, question):
    answer = model.complete(PROMPT.format(question=question))
    scope = {}
    exec("result = " + answer, scope)
    return scope["result"]
