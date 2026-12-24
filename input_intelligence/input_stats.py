import math


def calculate_length(data):
    """Return (number of characters, number of UTF-8 bytes).
    They differ when the text has non-ASCII characters."""

    characters = len(data)
    bytes_length = len(data.encode("utf-8"))

    return characters, bytes_lengthx


def calculate_frequency(data):
    """Count how many times each character appears."""

    frequency = {}

    for char in data:
        if char in frequency:
            frequency[char] += 1
        else:
            frequency[char] = 1

    return frequency


def calculate_entropy(data):
    """Shannon entropy of the UTF-8 bytes, in bits per byte (0 to 8)."""

    raw_data = data.encode("utf-8")

    if len(raw_data) == 0:
        return 0

    # Count how often each byte value appears.
    frequency = {}

    for byte in raw_data:
        if byte in frequency:
            frequency[byte] += 1
        else:
            frequency[byte] = 1

    total_bytes = len(raw_data)
    entropy = 0

    for count in frequency.values():
        probability = count / total_bytes
        entropy = entropy - (probability * math.log2(probability))

    return entropy
