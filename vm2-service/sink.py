"""Local-only HTTP parent. Never opens an outbound connection."""
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
class Sink(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        self.send_response(200);self.send_header('Content-Length','3');self.end_headers();self.wfile.write(b'OK\n')
    def do_CONNECT(self):
        self.send_response(200,'Connection Established');self.end_headers()
ThreadingHTTPServer(('127.0.0.1',38080),Sink).serve_forever()
