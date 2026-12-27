"""A host on the small internet: says who asks, answers questions for the DNS, and sends large files."""

import http.server
import socket
import struct
import sys
import threading

NAMES = {"one.example.com": "203.0.113.1", "two.example.com": "203.0.114.1", "web.example.com": "198.51.100.1", "db.corp.example": "10.9.0.7"}


class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        who = self.client_address[0].removeprefix("::ffff:")
        body = b"x" * 50_000_000 if self.path == "/large" else who.encode()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


def answer(question, asker):
    labels, at = [], 12
    while question[at]:
        labels.append(question[at + 1 : at + 1 + question[at]].decode())
        at += 1 + question[at]
    kind = struct.unpack(">H", question[at + 1 : at + 3])[0]
    name = ".".join(labels).lower()
    address = asker if name == "myip.opendns.com" else NAMES.get(name)
    code = 0 if address else 3
    found = address is not None and kind == 1
    head = question[:2] + struct.pack(">HHHHH", 0x8180 | code, 1, int(found), 0, 0)
    body = question[12 : at + 5]
    if found:
        body += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
    return head + body


def dns(address):
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind((address, 53))
    while True:
        question, asker = listener.recvfrom(2048)
        listener.sendto(answer(question, asker[0]), asker)


for place in sys.argv[1:]:
    threading.Thread(target=dns, args=(place,), daemon=True).start()
Server(("::", 80), Web).serve_forever()
