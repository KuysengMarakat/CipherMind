"""
Bridge between the web backend and the CipherMind engine.

Turns a raw input into the JSON shape the browser frontend expects
(see frontend/README.md and frontend/js/api/engine.js): a list of
candidates, each with its chain of steps, output, status and score.
"""

import base64
import re

from core.search import run_search
from modern.rsa_solver import looks_like_rsa, solve_rsa
from scoring.scorer import analyze_candidate
from validation.status import get_status, STATUS_MEANING, VERIFIED

# The frontend uses short status ids; the engine uses labels.
STATUS_ID = {
    "VERIFIED": "verified",
    "PARTIALLY VERIFIED": "partial",
    "UNSOLVED": "unsolved",
}

DEFAULT_FLAG_PATTERN = r"(?i)\b(?:flag|ctf|[a-z]+ctf|htb|thm)\{[^{}]+\}"


def flag_pattern_from_prefix(prefix):
    """Turn a flag prefix such as 'CTF{' into a search pattern."""
    if not prefix:
        return DEFAULT_FLAG_PATTERN
    prefix = prefix.strip()
    if prefix.endswith("{"):
        return re.escape(prefix) + r"[^}]*\}"
    return re.escape(prefix)


def decode_input(input_b64):
    """Base64 bytes from the browser -> text for the engine."""
    raw = base64.b64decode(input_b64)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        # Byte-preserving fallback for non-UTF-8 input.
        return raw.decode("latin-1")


def _b64(data):
    return base64.b64encode(data).decode("ascii")


def _candidate(steps, data, flag_matched):
    status = get_status(data, analyze_candidate(data, data), flag_matched)
    scores = analyze_candidate(data, data)
    return {
        "chain": [
            {
                "plugin": step.plugin,
                "params": getattr(step, "params", {}) or {},
                "explanation": step.explanation,
            }
            for step in steps
        ],
        "output_b64": _b64(data),
        "status": STATUS_ID.get(status, "unsolved"),
        "status_detail": STATUS_MEANING.get(status, ""),
        "score": scores.get("quality_score"),
        "next_step": None,
    }


def _rsa_candidates(text, pattern):
    """Build candidates from RSA weakness checks (no transform chain)."""
    from types import SimpleNamespace

    candidates = []
    for row in solve_rsa(text):
        if row["plaintext"] is None:
            continue
        data = row["plaintext"]
        try:
            recovered = data.decode("utf-8")
            matched = bool(re.search(pattern, recovered))
        except UnicodeDecodeError:
            matched = False
        step = SimpleNamespace(
            plugin=f"RSA: {row['check']}",
            params={"key": row["key"]},
            explanation=row["detail"],
        )
        candidates.append(_candidate([step], data, matched))
    return candidates


def solve(input_b64, flag_prefix=None, max_depth=8, beam_width=50,
          time_limit_s=30, max_candidates=12):
    """Run the engine and return the frontend's result shape."""
    text = decode_input(input_b64)
    pattern = flag_pattern_from_prefix(flag_prefix)

    # RSA challenges (n, e, c) go to the weakness checks.
    if looks_like_rsa(text):
        candidates = _rsa_candidates(text, pattern)
        return {
            "candidates": candidates,
            "stats": {
                "states_explored": len(candidates),
                "elapsed_ms": 0,
                "max_depth_reached": 1,
                "stop_reason": "rsa weakness checks",
            },
        }

    report = run_search(
        text,
        max_depth=min(max_depth, 6),
        beam_width=min(beam_width, 50),
        max_states=2000,
        time_budget=min(time_limit_s, 30),
        flag_pattern=pattern,
    )

    candidates = []
    for item in report["results"][:max_candidates]:
        matched = item.status == "VERIFIED"
        candidates.append(_candidate(item.steps, item.data, matched))

    return {
        "candidates": candidates,
        "stats": {
            "states_explored": report["states_examined"],
            "elapsed_ms": int(report["elapsed_seconds"] * 1000),
            "max_depth_reached": report["depth_reached"],
            "stop_reason": report["stopped_reason"],
        },
    }
