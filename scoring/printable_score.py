def calculate_printable_ratio(data):
    """Return the share of bytes that are printable ASCII (32 to 126).
    Readable text scores close to 1.0, random bytes much lower."""

    if not isinstance(data, bytes):
        raise TypeError("Input must be bytes")

    if len(data) == 0:
        return 0.0

    printable_count = 0

    for byte in data:
        if 32 <= byte <= 126:
            printable_count += 1

    return printable_count / len(data)
