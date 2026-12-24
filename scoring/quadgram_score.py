import math


# ==========================================
# 1. LOAD THE ENGLISH QUADGRAM DATASET
# ==========================================

def load_quadgram_scores(file_path):
    """Read "QUAD count" lines and turn each count into a log10 probability.
    Also return the floor score used for quadgrams not in the file."""

    quadgram_counts = {}
    total_count = 0

    with open(file_path, "r", encoding="utf-8") as file:

        for line in file:

            parts = line.split()

            if len(parts) != 2:
                continue

            quadgram = parts[0].upper()
            count = int(parts[1])

            if len(quadgram) == 4 and quadgram.isalpha():
                quadgram_counts[quadgram] = count
                total_count += count

    # Log probabilities can be added instead of multiplied, which avoids
    # very small numbers.
    quadgram_scores = {}

    for quadgram, count in quadgram_counts.items():
        probability = count / total_count
        quadgram_scores[quadgram] = math.log10(probability)

    # An unknown quadgram is treated as much rarer than any known one.
    floor_score = math.log10(0.01 / total_count)

    return quadgram_scores, floor_score


# ==========================================
# 2. SCORE A PIECE OF TEXT
# ==========================================

def calculate_quadgram_score(data, quadgram_scores, floor_score):
    """Average log10 probability of every 4-letter group in the text.
    Closer to zero means more like English. None if under 4 letters."""

    if not isinstance(data, bytes):
        raise TypeError("Input must be bytes")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None

    # Keep only the English letters A to Z.
    letter_list = [char for char in text.upper() if "A" <= char <= "Z"]
    letters = "".join(letter_list)

    if len(letters) < 4:
        return None

    total_score = 0
    count = len(letters) - 3

    for i in range(count):
        quadgram = letters[i:i + 4]
        total_score += quadgram_scores.get(quadgram, floor_score)

    return total_score / count
