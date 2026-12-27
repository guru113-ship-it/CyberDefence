"""An HTTP-only health target. Hold the connection open for TCP table sampling."""
import argparse
import ipaddress
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            return self.send_error(404)
        time.sleep(1.25)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"ok"}\n')

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    addr = ipaddress.IPv4Address(args.host)
    if not addr.is_private or addr.is_unspecified or addr.is_reserved:
        parser.error("Choose a specific private or loopback IPv4 address")
    with ThreadingHTTPServer((args.host, args.port), Health) as server:
        print(f"HTTP health target at {args.host}:{args.port}", flush=True)
        server.serve_forever()
