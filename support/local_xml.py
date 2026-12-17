"""Serve immutable fixture XML documents on an owned loopback listener."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading


class LocalXml:
    def __init__(self, documents, port=0):
        self.events = []
        events = self.events

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = documents.get(self.path)
                status = 200 if body is not None else 404
                events.append({'path': self.path, 'status': status})
                self.send_response(status)
                self.send_header('Content-Type', 'application/xml')
                self.send_header('Content-Length', str(len(body) if body is not None else 0))
                self.end_headers()
                if body is not None:
                    self.wfile.write(body)

            def log_message(self, format, *args):
                pass

        self.server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.base_url = 'http://127.0.0.1:' + str(self.server.server_port)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError('Owned XML listener did not stop')
