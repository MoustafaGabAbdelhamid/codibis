import ast
import tornado.escape
import tornado.web

PANELS = ["sales", "stock", "staff"]


class PanelHandler(tornado.web.RequestHandler):
    def get(self):
        slot = int(self.get_query_argument("slot", "0"))
        self.write({"panel": PANELS[slot]})


class GreetHandler(tornado.web.RequestHandler):
    def get(self):
        who = self.get_argument("who", "")
        self.write("<h1>" + who + "</h1>")


class EscapedHandler(tornado.web.RequestHandler):
    def get(self):
        who = tornado.escape.xhtml_escape(self.get_argument("who", ""))
        self.write(f"<h1>{who}</h1>")


class FormulaHandler(tornado.web.RequestHandler):
    def post(self):
        formula = self.get_body_argument("formula")
        variables = {"sales": 120, "cost": 45}
        result = eval(formula, {"__builtins__": None}, variables)
        self.write({"result": result})


class LiteralHandler(tornado.web.RequestHandler):
    def post(self):
        value = ast.literal_eval(self.get_body_argument("value"))
        self.write({"kind": type(value).__name__})


class SparkHandler(tornado.web.RequestHandler):
    def get(self):
        points = int(self.get_argument("points", "10"))
        if points > 500 or points < 1:
            raise tornado.web.HTTPError(400)
        self.write({"series": [0] * points})


def make_app():
    return tornado.web.Application(
        [(r"/panel", PanelHandler), (r"/greet", GreetHandler), (r"/formula", FormulaHandler)],
        cookie_secret="pine-harbor-92-lantern-QXv7",
    )
