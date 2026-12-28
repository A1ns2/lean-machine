"""A tiny web app with a hidden dependency.

python-magic loads the system library libmagic while it runs. No file says so,
so Lean Machine cannot see it, and the check has to catch it.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer

import magic


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        answer = magic.from_buffer(b"%PDF-1.4\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(answer)


HTTPServer(("", 9000), Handler).serve_forever()
