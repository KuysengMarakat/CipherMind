"""Small, standard-library decoders used by CipherMind."""

import base64
import html
import re
from urllib.parse import unquote_to_bytes

from decoders.base58_decoder import decode_base58


# ==========================================
# 1. BASE85
# ==========================================

def decode_base85(text):
    """Decode Base85 text into bytes."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    cleaned = "".join(text.split())

    if not cleaned:
        raise ValueError("Input cannot be empty")

    try:
        return base64.b85decode(cleaned.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as error:
        raise ValueError("Invalid Base85 input") from error


# ==========================================
# 2. OCTAL AND DECIMAL BYTE VALUES
# ==========================================

def decode_octal(text):
    """Decode octal byte values such as "110 145 154" into bytes."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    tokens = text.replace(",", " ").split()

    if not tokens:
        raise ValueError("Expected octal byte values separated by spaces")

    for token in tokens:
        if not re.fullmatch(r"[0-7]{1,3}", token):
            raise ValueError("Expected octal byte values separated by spaces")

    values = [int(token, 8) for token in tokens]

    # Three octal digits can reach 777, but one byte stops at 377.
    for value in values:
        if value > 255:
            raise ValueError("Octal values must represent bytes (0-377)")

    return bytes(values)


def decode_decimal(text):
    """Decode decimal byte values such as "72 101 108" into bytes."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    tokens = text.replace(",", " ").split()

    if not tokens:
        raise ValueError("Expected decimal byte values separated by spaces")

    for token in tokens:
        if not token.isdecimal():
            raise ValueError("Expected decimal byte values separated by spaces")

    values = [int(token, 10) for token in tokens]

    # Tokens are digits only, so a value can never be negative.
    for value in values:
        if value > 255:
            raise ValueError("Decimal values must be between 0 and 255")

    return bytes(values)


# ==========================================
# 3. URL AND HTML ENCODING
# ==========================================

def decode_url(text):
    """Decode URL percent-encoding such as "%48%69" into bytes."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    if not text or not re.search(r"%[0-9a-fA-F]{2}", text):
        raise ValueError("No valid URL percent-encoding found")

    # In URL forms a "+" means a space.
    return unquote_to_bytes(text.replace("+", " "))


def decode_html_entities(text):
    """Decode HTML entities such as "&#72;" or "&amp;" into UTF-8 bytes."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    entity_pattern = r"&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]+);"

    if not text or not re.search(entity_pattern, text):
        raise ValueError("No HTML entity found")

    decoded = html.unescape(text)

    # Something like "&abc;" looks like an entity but is not a real one.
    if decoded == text:
        raise ValueError("No recognized HTML entity found")

    return decoded.encode("utf-8")


# ==========================================
# 4. MORSE CODE
# ==========================================

MORSE_TO_TEXT = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9", ".-.-.-": ".",
    "--..--": ",", "..--..": "?", "-.-.--": "!"
}


def _decode_morse_letters(codes):
    """Turn a list of Morse codes such as [".-", "-..."] into "AB"."""

    letters = ""

    for code in codes:
        if code not in MORSE_TO_TEXT:
            raise ValueError(f"Unknown Morse code: {code}")
        letters += MORSE_TO_TEXT[code]

    return letters


def decode_morse(text):
    """Decode Morse code into bytes. Letters are split by spaces and
    words by "/"."""

    if not isinstance(text, str):
        raise TypeError("Input must be text")

    cleaned = text.strip()
    error_message = "Morse input may contain only dots, dashes, spaces and /"

    if not cleaned:
        raise ValueError(error_message)

    for char in cleaned:
        if char not in ".-/ ":
            raise ValueError(error_message)

    # Words are usually split by " / ", but "/" alone is also accepted.
    if " /" in cleaned:
        words = cleaned.split(" /")
    else:
        words = cleaned.split("/")

    decoded_words = []

    for word in words:

        codes = word.strip().split()

        if codes:
            decoded_words.append(_decode_morse_letters(codes))

    if not decoded_words:
        raise ValueError("Morse input cannot be empty")

    return " ".join(decoded_words).encode("utf-8")


# ==========================================
# 5. BASE58
# ==========================================

def decode_base58_text(text):
    """Decode Base58 text into bytes (same as decode_base58)."""

    return decode_base58(text)
