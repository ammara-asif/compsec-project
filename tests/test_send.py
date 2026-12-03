"""send() verdict rule against a raw local socket server (no Docker needed).

  python -m unittest discover tests
"""
import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from wafbench_common import send  # noqa: E402


def serve_once(raw: bytes) -> int:
    """Accept one connection, send `raw`, close. Returns the port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def run():
        c, _ = srv.accept()
        c.recv(65536)
        c.sendall(raw)
        c.close()
        srv.close()
    threading.Thread(target=run, daemon=True).start()
    return port


class TestSend(unittest.TestCase):
    def test_truncated_403_is_block(self):
        # Content-Length promises 1000 bytes, server closes after 10 (open-appsec block page)
        port = serve_once(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 1000\r\n\r\n0123456789")
        r = send(port, "GET", "/x")
        self.assertEqual((r.verdict, r.status, r.body_len), ("block", 403, 10))
        self.assertIn("truncated", r.detail)

    def test_truncated_200_with_marker_is_allow(self):
        port = serve_once(b"HTTP/1.1 200 OK\r\nX-Backend-Reached: 1\r\nContent-Length: 50\r\n\r\nok")
        self.assertEqual(send(port, "GET", "/x").verdict, "allow")

    def test_complete_403_is_block(self):
        port = serve_once(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\nno")
        r = send(port, "GET", "/x")
        self.assertEqual(r.verdict, "block")
        self.assertNotIn("truncated", r.detail)

    def test_200_without_marker_is_error(self):
        port = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        self.assertEqual(send(port, "GET", "/x").verdict, "error")


if __name__ == "__main__":
    unittest.main()
