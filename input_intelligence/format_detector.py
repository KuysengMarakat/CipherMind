import base64
import binascii
import re

from decoders.extra_decoders import (
    decode_base85,
    decode_octal,
    decode_decimal,
    decode_url,
    decode_html_entities,
    decode_morse,
    decode_base58_text,
)


BASE32_PATTERN = re.compile(r"[A-Z2-7]+=*")

BASE64_PATTERN = re.compile(r"[A-Za-z0-9+/]+={0,2}")

BASE58_PATTERN = re.compile(r"[1-9A-HJ-NP-Za-km-z]+")

BASE85_PATTERN = re.compile(
    r"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]+"
)

# The first bytes ("magic numbers") of common file types.
FILE_SIGNATURES = [
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("JPEG", b"\xff\xd8\xff"),
    ("GIF", b"GIF87a"),
    ("GIF", b"GIF89a"),
    ("PDF", b"%PDF-"),
    ("ZIP", b"PK\x03\x04"),
    ("GZIP", b"\x1f\x8b"),
]


# ==========================================
# 1. DETECT CHARACTER SET
# ==========================================

def detect_character_set(data):
    """List the kinds of characters in the text, such as "Numbers" or "ASCII"."""

    if data == "":
        return ["Empty input"]

    # Which kinds of characters were seen. A dict keeps this order,
    # so the labels always come out in the same order.
    found = {
        "Uppercase letters": False,
        "Lowercase letters": False,
        "Numbers": False,
        "Symbols": False,
        "Whitespace": False,
    }

    for character in data:
        if character.isupper():
            found["Uppercase letters"] = True
        if character.islower():
            found["Lowercase letters"] = True
        if character.isdigit():
            found["Numbers"] = True
        if not character.isalnum() and not character.isspace():
            found["Symbols"] = True
        if character.isspace():
            found["Whitespace"] = True

    result = []

    for label in found:
        if found[label]:
            result.append(label)

    if data.isascii():
        result.append("ASCII")
    else:
        result.append("Unicode")

    return result


# ==========================================
# 2. CHECK FILE SIGNATURE
# ==========================================

def detect_file_signature(raw_data):
    """Return the file type whose magic bytes start raw_data,
    or "No known file signature"."""

    if not isinstance(raw_data, bytes):
        raise TypeError("Input must be bytes")

    for file_name, signature in FILE_SIGNATURES:
        if raw_data.startswith(signature):
            return file_name

    return "No known file signature"


# ==========================================
# 3. CHECK PLAUSIBLE DECODED PAYLOAD
# ==========================================

def is_plausible_payload(raw_data):
    """Return True if decoded bytes look like real data, not random junk.
    Short output must be mostly printable text."""

    if not isinstance(raw_data, bytes):
        return False

    if not raw_data:
        return False

    # Known binary file types are always real data.
    if detect_file_signature(raw_data) != "No known file signature":
        return True

    # 16 bytes or more is long enough to be a real binary payload.
    # Shorter random bytes are too ambiguous.
    if len(raw_data) >= 16:
        return True

    try:
        text = raw_data.decode("utf-8")
    except UnicodeDecodeError:
        return False

    printable_count = 0

    for char in text:
        if char.isprintable() or char in "\t\n\r":
            printable_count += 1

    return printable_count / len(text) >= 0.80


# ==========================================
# 4. DECODE POSSIBLE FORMATS
# ==========================================

def _decode_binary(cleaned):
    """Decode a string of 0s and 1s, 8 bits per byte. None if not binary."""

    for character in cleaned:
        if character not in "01":
            return None

    if len(cleaned) % 8 != 0:
        return None

    byte_values = []

    for start in range(0, len(cleaned), 8):
        byte_values.append(int(cleaned[start:start + 8], 2))

    return bytes(byte_values)


def _decode_hex(cleaned):
    """Decode hexadecimal text. None if it is not valid hex."""

    try:
        hex_data = bytes.fromhex(cleaned)
    except ValueError:
        return None

    if len(hex_data) == 0:
        return None

    return hex_data


def _round_trip_matches(text, decoded, encode_function):
    """True if encoding the bytes again gives back the same text.
    When the text has no "=" padding, padding is ignored in the compare."""

    canonical = encode_function(decoded).decode("ascii")

    if "=" not in text:
        canonical = canonical.rstrip("=")

    return canonical == text


def _decode_strict_base32(text):
    """Decode Base32 only if it is exactly valid Base32. None otherwise.
    The round-trip check rejects text that only looks like Base32."""

    normalized = text.upper()

    if not BASE32_PATTERN.fullmatch(normalized):
        return None

    if "=" in normalized:
        if len(normalized) % 8 != 0:
            return None
        padded = normalized
    else:
        # Base32 groups are 8 characters; only these lengths can be cut short.
        if len(normalized) % 8 not in (0, 2, 4, 5, 7):
            return None
        padded = normalized + "=" * ((8 - len(normalized) % 8) % 8)

    try:
        decoded = base64.b32decode(padded, casefold=True)
    except (ValueError, binascii.Error):
        return None

    if not _round_trip_matches(normalized, decoded, base64.b32encode):
        return None

    if not is_plausible_payload(decoded):
        return None

    return decoded


def _decode_strict_base64(text):
    """Decode Base64 only if it is exactly valid Base64. None otherwise.
    The round-trip check rejects text that only looks like Base64."""

    if not BASE64_PATTERN.fullmatch(text):
        return None

    if "=" in text:
        if len(text) % 4 != 0:
            return None
        padded = text
    else:
        # One leftover character cannot hold a whole byte.
        if len(text) % 4 == 1:
            return None
        padded = text + "=" * ((4 - len(text) % 4) % 4)

    try:
        decoded = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None

    if not _round_trip_matches(text, decoded, base64.b64encode):
        return None

    if not is_plausible_payload(decoded):
        return None

    return decoded


def _try_extra_decoder(candidates, name, decoder, text):
    """Run one decoder and keep the result if it looks like real data."""

    try:
        decoded = decoder(text)
    except (ValueError, TypeError, UnicodeError):
        return

    if is_plausible_payload(decoded):
        candidates[name] = decoded


def _add_extra_formats(candidates, data):
    """Try the less common encodings and add the ones that work."""

    source = data.strip()

    # Very short text matches too many formats by chance.
    if len(source) < 6:
        return

    if BASE58_PATTERN.fullmatch(source):
        _try_extra_decoder(candidates, "Base58", decode_base58_text, source)

    # Plain letters are also valid Base85, so they are skipped.
    if not source.isalpha() and BASE85_PATTERN.fullmatch(source):
        _try_extra_decoder(candidates, "Base85", decode_base85, source)

    _try_extra_decoder(candidates, "Octal", decode_octal, data)
    _try_extra_decoder(candidates, "Decimal", decode_decimal, data)
    _try_extra_decoder(candidates, "URL", decode_url, data)
    _try_extra_decoder(candidates, "HTML entities", decode_html_entities, data)
    _try_extra_decoder(candidates, "Morse", decode_morse, data)


def decode_possible_formats(data):
    """Try every supported encoding on the text. Return a dict that maps
    each format that worked (for example "Base64") to its decoded bytes."""

    if not isinstance(data, str):
        raise TypeError("Input must be text")

    candidates = {}

    # Binary and hex may be written with spaces, so remove all of them.
    cleaned = "".join(data.split())

    if cleaned == "":
        return candidates

    binary_data = _decode_binary(cleaned)
    if binary_data is not None:
        candidates["Binary"] = binary_data

    hex_data = _decode_hex(cleaned)
    if hex_data is not None:
        candidates["Hexadecimal"] = hex_data

    # Base32 and Base64 must be one block of text with no spaces inside.
    base32_data = _decode_strict_base32(data.strip())
    if base32_data is not None:
        candidates["Base32"] = base32_data

    base64_data = _decode_strict_base64(data.strip())
    if base64_data is not None:
        candidates["Base64"] = base64_data

    _add_extra_formats(candidates, data)

    return candidates


# ==========================================
# 5. VALIDATE UTF-8
# ==========================================

def validate_utf8(raw_data):
    """Return True if the bytes are valid UTF-8 text."""

    try:
        raw_data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False
