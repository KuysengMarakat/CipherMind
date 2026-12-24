
# ==========================================
# Repeating-key XOR
# ==========================================
# XOR with the same key twice gives back the original data,
# so encryption and decryption are the same operation.


def xor_bytes(data, key):
    """XOR each data byte with the key. The key repeats when it is shorter."""

    if not isinstance(data, bytes):
        raise TypeError("Data must be bytes")

    if not isinstance(key, bytes):
        raise TypeError("Key must be bytes")

    if len(key) == 0:
        raise ValueError("Key cannot be empty")

    result = []

    for index in range(len(data)):

        # "% len(key)" goes back to the start of the key
        key_byte = key[index % len(key)]

        result.append(data[index] ^ key_byte)

    return bytes(result)


def xor_encrypt(plaintext, key):
    """Encrypt bytes with a repeating XOR key."""

    return xor_bytes(plaintext, key)


def xor_decrypt(ciphertext, key):
    """Decrypt bytes with a repeating XOR key."""

    return xor_bytes(ciphertext, key)
