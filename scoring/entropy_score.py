import math


def calculate_entropy(data):
    """Shannon entropy of the bytes, in bits per byte (0 to 8).
    Plain text is low; random or encrypted data is close to 8."""

    if not isinstance(data, bytes):
        raise TypeError("Input must be bytes")

    if len(data) == 0:
        return 0.0

    # Count how often each byte value appears.
    frequency = {}

    for byte in data:
        if byte not in frequency:
            frequency[byte] = 1
        else:
            frequency[byte] += 1

    entropy = 0.0
    total_bytes = len(data)

    for count in frequency.values():
        probability = count / total_bytes
        entropy -= probability * math.log2(probability)

    return entropy


def calculate_entropy_change(parent_data, child_data):
    """Entropy of the child minus entropy of the parent.
    A negative value means the decode made the data more ordered."""

    parent_entropy = calculate_entropy(parent_data)
    child_entropy = calculate_entropy(child_data)

    return child_entropy - parent_entropy
