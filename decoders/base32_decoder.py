import base64


def decode_base32(data):
    """Decode Base32 text into bytes. Spaces and missing padding are allowed."""

    if not isinstance(data, str):
        raise TypeError("Input must be text")

    # Base32 is case-insensitive and spaces carry no data.
    data = "".join(data.split()).upper()

    if not data:
        raise ValueError("Input cannot be empty")

    # Python needs the length to be a multiple of 8, so add "=" padding.
    padding = (8 - len(data) % 8) % 8
    data += "=" * padding

    return base64.b32decode(data, casefold=True)
