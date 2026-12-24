"""Render analysis results as readable text or JSON."""

import json


def render_json(result):
    """Return an AnalysisResult as pretty-printed JSON text."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def render_markdown(result):
    """Return an AnalysisResult as a short plain-text report."""
    lines = [
        "CipherMind — Classical Cipher Analysis",
        "=" * 40,
        f"Characters: {result.character_count}",
        f"Latin letters: {result.letter_count}",
        f"Index of coincidence: {result.index_of_coincidence:.4f}",
        "",
        "Most frequent letters:",
    ]

    for letter, count in result.top_letters:
        lines.append(f"  {letter}: {count}")

    lines.append("")
    lines.append("Top Caesar-shift candidates:")
    for item in result.candidates:
        lines.append(f"  shift {item.shift:2d} (score {item.score:.2f}): {item.plaintext}")

    lines.append("")
    lines.append("Educational note: Caesar analysis applies only to this classical toy cipher.")
    return "\n".join(lines)
