import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

CHOICES = ["tea", "coffee", "juice"]
VOTES = [0, 0, 0]


def page(title, content):
    return "<html><head><title>%s</title></head><body>%s</body></html>" % (title, content)


class PollHandler(BaseHTTPRequestHandler):
    def send_html(self, text):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(text.encode())

    def do_GET(self):
        params = parse_qs(urlsplit(self.path).query)
        if self.path.startswith("/vote"):
            option = int(params.get("option", ["0"])[0])
            VOTES[option] += 1
            self.send_html(page("Thanks", html.escape(CHOICES[option])))
        elif self.path.startswith("/hello"):
            who = params.get("who", ["you"])[0]
            self.send_html(page("Hello", "Hi " + who))
        elif self.path.startswith("/result"):
            index = int(params.get("option", ["0"])[0])
            if index not in range(len(CHOICES)):
                self.send_error(404)
                return
            self.send_html(page("Result", str(VOTES[index])))
        elif self.path.startswith("/bars"):
            width = int(params.get("width", ["10"])[0])
            self.send_html(page("Bars", "#" * width))
        else:
            self.send_error(404)


if __name__ == "__main__":
    ThreadingHTTPServer(("", 8080), PollHandler).serve_forever()
