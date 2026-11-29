"""The web backend bridge returns the frontend's result shape."""

import base64
import unittest

from backend import engine_api


def solve_text(text, flag_prefix="CTF{"):
    return engine_api.solve(
        base64.b64encode(text.encode()).decode(), flag_prefix=flag_prefix
    )


class EngineApiTests(unittest.TestCase):
    def test_multi_layer_is_verified(self):
        result = solve_text(
            "5545645465336b3062444e6c4e563877633139774d48457a66513d3d"
        )
        best = result["candidates"][0]
        self.assertEqual(best["status"], "verified")
        self.assertEqual(
            [step["plugin"] for step in best["chain"]],
            ["Hexadecimal", "Base64", "Caesar (Shift 13)"],
        )
        self.assertEqual(
            base64.b64decode(best["output_b64"]).decode(), "CTF{l4y3r5_0f_c0d3}"
        )
        self.assertIn("stop_reason", result["stats"])

    def test_result_shape_has_required_fields(self):
        best = solve_text("4354467b6865785f666c61677d")["candidates"][0]
        for field in ("chain", "output_b64", "status", "status_detail", "score"):
            self.assertIn(field, best)

    def test_weak_rsa_is_solved(self):
        import random

        def is_prime(n):
            if n < 2:
                return False
            for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
                if n % p == 0:
                    return n == p
            d, s = n - 1, 0
            while d % 2 == 0:
                d //= 2
                s += 1
            for a in (2, 3, 5, 7, 11, 13, 17, 19, 23):
                x = pow(a, d, n)
                if x in (1, n - 1):
                    continue
                for _ in range(s - 1):
                    x = pow(x, 2, n)
                    if x == n - 1:
                        break
                else:
                    return False
            return True

        rng = random.Random(3)

        def prime(bits):
            x = rng.getrandbits(bits) | (1 << (bits - 1)) | 1
            while not is_prime(x):
                x += 2
            return x

        m = int.from_bytes(b"CTF{web_rsa}", "big")
        n = prime(512) * prime(512)
        text = f"n = {n}\ne = 3\nc = {pow(m, 3, n)}"
        best = solve_text(text)["candidates"][0]
        self.assertEqual(best["status"], "verified")
        self.assertTrue(best["chain"][0]["plugin"].startswith("RSA"))

    def test_flag_pattern_from_prefix(self):
        self.assertEqual(
            engine_api.flag_pattern_from_prefix("CTF{"), r"CTF\{[^}]*\}"
        )


if __name__ == "__main__":
    unittest.main()
