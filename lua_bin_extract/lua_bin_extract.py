import argparse
import os
import struct

# ============================================================
# Constants
# ============================================================

START_OFFSET = 0x18

# ============================================================
# Main binary extractor
# ============================================================

def extract_files_from_bin(bin_path):
    base_folder = os.path.dirname(bin_path)

    with open(bin_path, "rb") as f:
        f.seek(START_OFFSET)

        entries = []
        first_blob_offset = None

        # Read headers
        while True:
            name_len_bytes = f.read(1)
            if not name_len_bytes:
                break

            name_len = name_len_bytes[0]
            name_bytes = f.read(name_len)
            if len(name_bytes) != name_len:
                break

            name = name_bytes.decode("utf-8", errors="ignore")

            offset_bytes = f.read(4)
            size_bytes = f.read(4)
            if len(offset_bytes) < 4 or len(size_bytes) < 4:
                break

            data_offset = struct.unpack("<I", offset_bytes)[0]  # Little-endian
            data_size = struct.unpack("<I", size_bytes)[0]

            entries.append((name, data_offset, data_size))

            if first_blob_offset is None or data_offset < first_blob_offset:
                first_blob_offset = data_offset

            # Stop once header reading reaches blob area
            if f.tell() >= first_blob_offset:
                break

        # Extract files
        for name, offset, size in entries:
            out_path = os.path.join(base_folder, name + ".lua")
            os.makedirs(os.path.dirname(out_path), exist_ok=True)

            f.seek(offset)
            data = f.read(size)

            with open(out_path, "wb") as out_file:
                out_file.write(data)

            print(f"Extracted: {out_path} ({size} bytes)")

# ============================================================
# Process all files
# ============================================================

def process_folder(input_folder):
    input_folder = os.path.abspath(input_folder)
    if not os.path.isdir(input_folder):
        raise ValueError(f"Folder does not exist: {input_folder}")

    for root, dirs, files in os.walk(input_folder):
        for filename in files:
            if not filename.lower().endswith(".bin"):
                continue

            bin_path = os.path.join(root, filename)
            print(f"[+] Extracting {os.path.relpath(bin_path)} ...")
            try:
                extract_files_from_bin(bin_path)
            except Exception as e:
                print(f"[!] Failed to extract {bin_path}: {e}")

# ============================================================
# Command line entry
# ============================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Unpack binary blobs into Lua files.")
    parser.add_argument("folder", help="Path to folder containing .bin files")
    args = parser.parse_args()
    process_folder(args.folder)
