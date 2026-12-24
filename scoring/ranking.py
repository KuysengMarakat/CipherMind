def rank_candidates(results):
    """Sort decoded results from best to worst.
    sorted() is stable, so results with equal scores keep their order."""

    return sorted(
        results,
        key=get_ranking_score,
        reverse=True
    )


def get_ranking_score(result):
    """Build the sort key: (worked, quality, quadgram, printable).
    Python compares tuples item by item, so quality matters most."""

    # Failed results go to the bottom.
    if result.error:
        return (0, 0, 0, 0)

    scores = result.scores or {}

    quality = scores.get("quality_score", 0)
    quadgram = scores.get("quadgram_score")
    printable = scores.get("printable_ratio", 0)

    # No quadgram score (too few letters) sorts below any real score.
    if quadgram is None:
        quadgram = float("-inf")

    return (1, quality, quadgram, printable)
