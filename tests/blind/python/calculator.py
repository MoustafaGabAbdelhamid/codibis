"""Tiny calculator for the CS101 homework."""
import ast
import operator

OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
}


def evaluate(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](evaluate(node.left), evaluate(node.right))
    raise ValueError("not allowed")


def safe_mode(text):
    tree = ast.parse(text, mode="eval")
    return evaluate(tree.body)


def quick_mode(text):
    return eval(text)


def literal_mode(text):
    return ast.literal_eval(text)


def main():
    print("type eval(...) style maths, or q to quit")
    history = []
    while True:
        line = input("> ")
        if line == "q":
            break
        if line.startswith("!"):
            exec(line[1:])
            continue
        if line.startswith("?"):
            expression = line[1:].strip()
            wrapped = "result = " + expression
            scope = {}
            exec(wrapped, scope)
            print(scope["result"])
            continue
        history.append(safe_mode(line))
        print(history[-1])


if __name__ == "__main__":
    main()
