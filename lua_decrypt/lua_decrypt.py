import argparse
import os
import struct
import zlib
from typing import Tuple
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# ============================================================
# Constants
# ============================================================

MAGIC_NORMAL = bytes([0x22, 0x4A, 0x67])
MAGIC_COMPRESSED = bytes([0x22, 0x4A, 0xEF])

HEADER_SIZE = 4
HASH_SIZE = 4

# ============================================================
# Static crypto material
# ============================================================

RAW_KEY_BYTES = bytearray([
    0x99, 0x64, 0xB1, 0xB0,
    0x6B, 0x03, 0x8D, 0x7F,
    0xB7, 0x7D, 0xB6, 0xA7,
    0x54, 0x90, 0x8B, 0x73,
])

ZERO_IV = bytes(16)  # mIV = 0 → AES-CBC zero IV

# ============================================================
# Hash functions
# ============================================================

def get_str_upper_hash(s: str) -> int:
    """
    Native equivalent:
        Framework_Runtime_Encrypt_DecodeReader__GetStrUpperHash

    Behavior:
      - Uppercases ASCII a-z
      - Rolling hash: h = h * 31 + char
      - 32-bit overflow
    """
    if not s:
        return 0

    h = 0
    for c in s:
        if 'a' <= c <= 'z':
            c = chr(ord(c) - 32)
        h = (h * 31 + ord(c)) & 0xFFFFFFFF
    return h


def get_hash_code(data: bytes, offset: int = 0, length: int | None = None) -> int:
    """
    Native equivalent:
        Framework_Runtime_Encrypt_DecodeReader__GetHashCode

    Behavior:
      - h starts at 17
      - h = h * 31 + byte
      - 32-bit overflow
    """
    if length is None:
        length = len(data) - offset

    if offset + length <= offset:
        return 17

    h = 17
    end = offset + length

    for b in data[offset:end]:
        h = (h * 31 + b) & 0xFFFFFFFF

    return h

# ============================================================
# Key derivation
# ============================================================

def get_mixed_key(reader_context: str) -> Tuple[bytes, bytes]:
    """
    Native equivalent:
        Framework_Runtime_Encrypt_DecodeReader__GetMixedKey_97539512
    """
    h = get_str_upper_hash(reader_context)
    print(f"[+] StrUpperHash = 0x{h:08X}")

    key = bytearray(RAW_KEY_BYTES)
    shift = 0

    for i in range(len(key)):
        key[i] ^= (h >> (shift & 0x18)) & 0xFF
        shift += 8

    return bytes(key), ZERO_IV

# ============================================================
# Crypto transform
# ============================================================

def create_crypto_transform(key: bytes, iv: bytes):
    return AES.new(key, AES.MODE_CBC, iv)

# ============================================================
# AES decrypt
# ============================================================

def decode_read_res(
    reader_context: str,
    encrypted_data: bytes,
    offset: int,
    length: int,
    mode: int,
) -> bytes:
    """
    Native equivalent:
        Framework_Runtime_Encrypt_DecodeReader__DecodeReadRes
    """
    print("[+] DecodeReadRes")
    print(f"    mode byte: 0x{mode:02X}")
    print(f"    offset: {offset}")
    print(f"    length: {length}")

    key, iv = get_mixed_key(reader_context)

    print(f"[+] AES key: {key.hex()}")
    print(f"[+] AES IV : {iv.hex()}")

    cipher = create_crypto_transform(key, iv)

    ciphertext = encrypted_data[offset:offset + length]
    plaintext_padded = cipher.decrypt(ciphertext)

    try:
        return unpad(plaintext_padded, AES.block_size)
    except ValueError:
        return plaintext_padded

# ============================================================
# Main Lua blob decoder
# ============================================================

def decode_lua_blob(blob: bytes, reader_context: str) -> bytes:
    """
    Native equivalent:
        Framework_Runtime_Encrypt_DecodeReader__TryDecode
    """
    print(f"[+] Input size: {len(blob)} bytes")

    if len(blob) < HEADER_SIZE:
        raise ValueError("Data too small")

    magic = blob[:3]
    mode_byte = blob[3]

    print(f"[+] Magic: {magic.hex(' ')}")
    print(f"[+] Mode byte: 0x{mode_byte:02X}")

    if magic == MAGIC_NORMAL:
        compressed = False
    elif magic == MAGIC_COMPRESSED:
        compressed = True
    else:
        raise ValueError("Invalid magic header")

    encrypted_payload = blob[HEADER_SIZE:]
    print(f"[+] Encrypted payload size: {len(encrypted_payload)}")

    decoded = decode_read_res(
        reader_context,
        encrypted_payload,
        0,
        len(encrypted_payload),
        mode_byte,
    )

    if len(decoded) < HASH_SIZE:
        raise ValueError("Decoded data too small")

    expected_hash = struct.unpack("<I", decoded[:4])[0]
    payload = decoded[4:]

    actual_hash = get_hash_code(payload)

    print(f"[+] Expected hash: 0x{expected_hash:08X}")
    print(f"[+] Actual hash:   0x{actual_hash:08X}")

    if expected_hash != actual_hash:
        raise ValueError("Hash mismatch")

    if compressed:
        print("[+] Decompressing payload...")
        payload = zlib.decompress(payload)
        print(f"[+] Decompressed size: {len(payload)}")

    print("[+] Decode successful")
    return payload

# ============================================================
# Process all files
# ============================================================

def process_folder(input_folder: str):
    input_folder = os.path.abspath(input_folder)
    if not os.path.isdir(input_folder):
        raise ValueError(f"Folder does not exist: {input_folder}")

    output_folder = f"{input_folder}_decrypted"
    os.makedirs(output_folder, exist_ok=True)

    for root, dirs, files in os.walk(input_folder):
        # Determine the relative path to preserve folder structure
        rel_path = os.path.relpath(root, input_folder)
        out_dir = os.path.join(output_folder, rel_path)
        os.makedirs(out_dir, exist_ok=True)

        for filename in files:
            if not filename.endswith(".lua"):
                continue
            filepath = os.path.join(root, filename)
            relative_filepath = os.path.relpath(filepath, os.getcwd())
            print(f"[+] Decrypting {relative_filepath} ...")
            reader_context = os.path.splitext(filename)[0]
            try:
                with open(filepath, "rb") as f:
                    data = f.read()
                decoded = decode_lua_blob(data, reader_context)
                output_path = os.path.join(out_dir, filename)
                with open(output_path, "wb") as f:
                    f.write(decoded)
                print(f"[+] Decrypted {relative_filepath} → {os.path.relpath(output_path, os.getcwd())}\n")
            except Exception as e:
                print(f"[!] Failed to decode {relative_filepath}: {e}\n")

# ============================================================
# Command line entry
# ============================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Decrypt Lua files in a folder.")
    parser.add_argument("folder", help="Path to folder containing .lua files")
    args = parser.parse_args()
    process_folder(args.folder)
