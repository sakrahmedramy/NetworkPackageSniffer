"""Tests for the part of analyzer.py that reads the file. No window is opened."""
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

import matplotlib
matplotlib.use("Agg")  # draw in memory, not on the screen

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

# analyzer.py opens its window as soon as it is imported, so the window parts are
# replaced with fakes while it loads
with patch("matplotlib.animation.FuncAnimation"), patch("matplotlib.pyplot.show"), patch("builtins.print"):
    import analyzer


def packet(l4="TCP", dst="1.1.1.1", sport=50000, dport=443):
    return json.dumps({"l4": l4, "dst": dst, "sport": sport, "dport": dport}) + "\n"


class AnalyzerTest(unittest.TestCase):

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, "packets.jsonl")
        self.analyzer = analyzer.SimpleAnalyzer(self.path)

    def tearDown(self):
        self.folder.cleanup()

    def write(self, text):
        with open(self.path, "a") as f:
            f.write(text)

    def test_counts_protocols_and_destinations(self):
        self.write(packet("TCP", "1.1.1.1") + packet("UDP", "8.8.8.8") + packet("TCP", "1.1.1.1"))
        self.analyzer.read_new()

        self.assertEqual(3, self.analyzer.total)
        self.assertEqual({"TCP": 2, "UDP": 1}, self.analyzer.protocols)
        self.assertEqual({"1.1.1.1": 2, "8.8.8.8": 1}, self.analyzer.top_ips)

    def test_known_ports_get_a_name(self):
        self.write("".join(packet(dport=p) for p in (80, 443, 53, 22, 5000)))
        self.analyzer.read_new()

        self.assertEqual({"HTTP": 1, "HTTPS": 1, "DNS": 1, "SSH": 1, "Port 5000": 1},
                         self.analyzer.top_ports)

    def test_question_and_answer_are_the_same_service(self):
        self.write(packet(sport=50000, dport=443))  # computer -> website
        self.write(packet(sport=443, dport=50000))  # website -> computer
        self.analyzer.read_new()

        self.assertEqual({"HTTPS": 2}, self.analyzer.top_ports)

    def test_packet_without_ports_is_not_a_service(self):
        self.write(packet("OTHER", sport=0, dport=0))  # for example a ping
        self.analyzer.read_new()

        self.assertEqual(1, self.analyzer.total)
        self.assertEqual({}, self.analyzer.top_ports)

    def test_second_read_only_sees_new_lines(self):
        self.write(packet())
        self.analyzer.read_new()
        self.write(packet())
        self.analyzer.read_new()

        self.assertEqual(2, self.analyzer.total)  # 3 if it started again from the top

    def test_broken_line_is_skipped(self):
        self.write("not json\n" + packet())
        self.analyzer.read_new()

        self.assertEqual(1, self.analyzer.total)

    def test_missing_file_is_not_an_error(self):
        self.analyzer.read_new()

        self.assertEqual(0, self.analyzer.total)


if __name__ == "__main__":
    unittest.main()
