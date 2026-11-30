"""Trusted TLS origin and TCP receipt counter for the local native-engine test."""
import http.server
import json
from pathlib import Path
import secrets
import socket
import ssl
import threading

marker = secrets.token_hex(16)
Path("marker").write_text(marker)


def record(name, value):
    with open(name, "a") as file:
        file.write(json.dumps(value) + "\n")


class Origin(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        record("requests", [self.path, self.headers.get("host"), "authorization" in self.headers])
        if self.path == "/worker-read":
            body = (f'<!doctype html><title>Title {marker}</title>'
                    '<link rel="stylesheet" href="/redirect.css">'
                    f'<main>Body {marker}</main>').encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
        elif self.path == "/redirect.css":
            body = b""
            self.send_response(302)
            self.send_header("Location", "https://denied.browserd.test/blocked.css")
        else:
            body = b""
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def count_connections(listener):
    while True:
        peer, _ = listener.accept()
        record("denied", True)
        peer.close()


tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("host.pem", "host.key")
tls.set_servername_callback(lambda _sock, name, _ctx: record("sni", name))
with http.server.ThreadingHTTPServer(("93.184.216.34", 443), Origin) as server, socket.socket() as denied:
    denied.bind(("93.184.216.35", 443))
    denied.listen()
    threading.Thread(target=count_connections, args=(denied,), daemon=True).start()
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    Path("origin-ready").touch()
    server.serve_forever()
