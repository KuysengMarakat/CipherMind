"""zlib / gzip decompression and string reversal (proposal Module B)."""

import base64
import gzip
import subprocess
import sys
import unittest
import zlib

from core.search import run_search
from plugins.compression_plugins import (
    Base64DecompressPlugin,
    HexDecompressPlugin,
)
from plugins.reverse_plugin import ReversePlugin
from reporting.solve_script import build_solve_script


def solve(ciphertext):
    report = run_search(ciphertext, max_depth=4, flag_pattern=r"CTF\{[^}]+\}")
    return report["results"][0]


def run_script(source):
    done = subprocess.run(
        [sys.executable, "-I", "-c", source],
        capture_output=True, text=True, timeout=30, check=True,
    )
    return done.stdout.strip()


class DecompressPluginTests(unittest.TestCase):
    def test_base64_gzip(self):
        data = base64.b64encode(gzip.compress(b"hello")).decode()
        self.assertEqual(Base64DecompressPlugin().apply(data), b"hello")

    def test_hex_zlib(self):
        data = zlib.compress(b"hello").hex()
        self.assertEqual(HexDecompressPlugin().apply(data), b"hello")

    def test_plain_base64_is_not_claimed(self):
        data = base64.b64encode(b"not compressed").decode()
        self.assertEqual(Base64DecompressPlugin().detect(data), 0.0)


class SearchTests(unittest.TestCase):
    def test_gzip_then_base64_solved_and_reproduced(self):
        ciphertext = base64.b64encode(gzip.compress(b"CTF{gzip_layer}")).decode()
        best = solve(ciphertext)
        self.assertEqual(best.text, "CTF{gzip_layer}")
        script = build_solve_script(ciphertext, best.steps)
        self.assertEqual(run_script(script), "CTF{gzip_layer}")

    def test_zlib_then_hex(self):
        best = solve(zlib.compress(b"CTF{zlib_layer}").hex())
        self.assertEqual(best.text, "CTF{zlib_layer}")

    def test_reversed_flag(self):
        best = solve("CTF{reversed}"[::-1])
        self.assertEqual(best.text, "CTF{reversed}")
        self.assertEqual(best.steps[0].plugin, "Reverse")

    def test_reverse_detect(self):
        plugin = ReversePlugin()
        self.assertEqual(plugin.detect("}galf{FTC"), 0.9)
        self.assertEqual(plugin.detect("x"), 0.0)


if __name__ == "__main__":
    unittest.main()
