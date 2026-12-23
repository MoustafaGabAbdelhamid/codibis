from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
import html

ENTRIES = []


class Guestbook(BaseHTTPRequestHandler):
    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        visitor = query.get("name", ["anonymous"])[0]
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        page = "<html><body><h1>Welcome %s</h1>" % visitor
        for entry in ENTRIES:
            page += "<p>" + html.escape(entry) + "</p>"
        page += "</body></html>"
        self.wfile.write(page.encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length < 0 or length > 4096:
            self.send_error(413)
            return
        form = parse_qs(self.rfile.read(length).decode())
        ENTRIES.append(form.get("message", [""])[0])
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()


def serve(port=8000):
    HTTPServer(("127.0.0.1", port), Guestbook).serve_forever()


if __name__ == "__main__":
    serve()
