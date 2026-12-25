"""Runs the real sniffer, sends real UDP packets and checks the JSON it writes.
A raw socket needs root: sudo make test-live
"""
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest

SNIFFER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build", "sniffer")


@unittest.skipUnless(os.geteuid() == 0, "raw sockets need root")
class LiveCaptureTest(unittest.TestCase):

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        # The sniffer writes packets.jsonl in the folder where it runs
        self.sniffer = subprocess.Popen([SNIFFER], cwd=self.folder.name)
        self.sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sender.bind(("127.0.0.1", 0))

    def tearDown(self):
        self.sniffer.kill()
        self.sniffer.wait()
        self.sender.close()
        self.folder.cleanup()

    def capture(self, port):
        """Sends a packet every 0.1 s until the sniffer has written one (5 s at most)."""
        path = os.path.join(self.folder.name, "packets.jsonl")
        source_port = self.sender.getsockname()[1]
        for _ in range(50):
            self.sender.sendto(b"hello", ("127.0.0.1", port))
            time.sleep(0.1)
            if not os.path.exists(path):
                continue
            with open(path) as f:
                for line in f:
                    if not line.endswith("\n"):
                        continue
                    found = json.loads(line)
                    if found.get("sport") == source_port:
                        return found
        self.fail("the sniffer did not write the packet")

    def test_real_udp_packet(self):
        found = self.capture(54321)

        self.assertEqual("UDP", found["l4"])
        self.assertEqual("127.0.0.1", found["dst"])
        self.assertEqual(54321, found["dport"])
        self.assertEqual(20 + 8 + 5, found["len"])  # IP header + UDP header + "hello"

    def test_ports_are_right_when_ip_header_is_longer(self):
        # 4 bytes of IP options make the IP header 24 bytes (IHL = 6), so the ports move
        self.sender.setsockopt(socket.IPPROTO_IP, socket.IP_OPTIONS, b"\x01\x01\x01\x01")
        found = self.capture(54322)

        self.assertEqual(54322, found["dport"])
        self.assertEqual(24 + 8 + 5, found["len"])

    def test_local_packet_is_written_once(self):
        self.capture(54323)                                    # the sniffer is running now
        self.sender.sendto(b"only one", ("127.0.0.1", 54324))
        time.sleep(0.5)

        with open(os.path.join(self.folder.name, "packets.jsonl")) as f:
            ports = [json.loads(line).get("dport") for line in f]
        self.assertEqual(1, ports.count(54324))


if __name__ == "__main__":
    unittest.main()
