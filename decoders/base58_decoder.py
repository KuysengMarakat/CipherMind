# Base58 alphabet used by Bitcoin. It leaves out 0, O, I and l
# because they look alike.
BASE58_ALPHABET = (
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZ"
    "abcdefghijkmnopqrstuvwxyz"
)


def decode_base58(data):
    """Decode Base58 text into bytes."""

    if not isinstance(data, str):
        raise TypeError("Input must be text")

    data = data.strip()

    if not data:
        raise ValueError("Input cannot be empty")

    # Read the text as one big number written in base 58.
    number = 0

    for char in data:

        if char not in BASE58_ALPHABET:
            raise ValueError("Invalid Base58 character")

        digit = BASE58_ALPHABET.index(char)
        number = number * 58 + digit

    # Write the number out as big-endian bytes.
    if number == 0:
        decoded = b""
    else:
        length = (number.bit_length() + 7) // 8
        decoded = number.to_bytes(length, "big")

    # Each leading "1" stands for one zero byte, which the number loses.
    leading_zeros = len(data) - len(data.lstrip("1"))

    return b"\x00" * leading_zeros + decoded
