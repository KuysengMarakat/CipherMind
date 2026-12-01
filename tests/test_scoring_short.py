"""Very short outputs must not get a perfect quality score."""

import unittest

from scoring.scorer import analyze_candidate


def quality(data):
    return analyze_candidate(data, data)["quality_score"]


class ShortOutputScoringTests(unittest.TestCase):
    def test_tiny_junk_scores_below_a_real_word(self):
        # "I" is a real word, but three characters are no English evidence.
        self.assertLess(quality(b"I':"), quality(b"Hello"))
        self.assertLessEqual(quality(b"I':"), 0.5)


if __name__ == "__main__":
    unittest.main()
