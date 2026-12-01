"""延迟检测：只接受真正的 204；端口归属解析。"""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import v2core


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        mode = self.server.mode
        if mode == '204':
            self.send_response(204)
            self.end_headers()
        else:
            body = b'<html>portal</html>'
            self.send_response(200)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)


def _serve(mode):
    srv = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
    srv.mode = mode
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class ProbeTest(unittest.TestCase):
    def test_accepts_204(self):
        srv = _serve('204')
        try:
            lat, err = v2core._probe(srv.server_address[1], 'http://x/generate_204', 3.0)
            self.assertIsNotNone(lat)
            self.assertIsNone(err)
        finally:
            srv.shutdown()

    def test_rejects_200_with_body(self):
        srv = _serve('200')
        try:
            lat, err = v2core._probe(srv.server_address[1], 'http://x/generate_204', 3.0)
            self.assertIsNone(lat)
            self.assertIn('http200', err)
        finally:
            srv.shutdown()

    def test_rejects_refused_port(self):
        import socket
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        port = s.getsockname()[1]
        s.close()
        lat, err = v2core._probe(port, 'http://x/generate_204', 1.0)
        self.assertIsNone(lat)


class PortOwnerTest(unittest.TestCase):
    def test_own_listening_port_has_pid(self):
        import os, socket
        srv = ThreadingHTTPServer(('127.0.0.1', 0), _Handler)
        srv.mode = '204'
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            owners = v2core._port_owner_map()
            self.assertEqual(owners.get(srv.server_address[1]), os.getpid())
        finally:
            srv.shutdown()
