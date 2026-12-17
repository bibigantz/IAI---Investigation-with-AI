import argparse
import os
import shutil
import hashlib
import sys
from pathlib import Path


def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    try:
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(65536), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        print(f"[-] Hash error for '{file_path}': {e}", file=sys.stderr)
        return None


def main():
    parser = argparse.ArgumentParser(description="Automate the ingestion of files into a local 'Extracted_Files' directory.")
    parser.add_argument("file_path", help="The absolute or relative path of the file to process.")
    args = parser.parse_args()

    source_path = Path(args.file_path)

    if source_path.is_symlink():
        print(f"[-] Error: Refusing to copy symlink '{source_path}'.", file=sys.stderr)
        sys.exit(1)

    if not source_path.is_file():
        print(f"[-] Error: The path '{source_path}' is invalid or is not a file.", file=sys.stderr)
        sys.exit(1)

    src_hash = calculate_sha256(source_path)
    if src_hash is None:
        sys.exit(1)

    script_dir = Path(os.path.abspath(__file__)).parent
    extracted_folder = script_dir / "Extracted_Files"
    extracted_folder.mkdir(parents=True, exist_ok=True)

    destination_path = extracted_folder / source_path.name

    try:
        shutil.copy2(source_path, destination_path)
    except Exception as e:
        print(f"[-] An error occurred during file transfer: {e}", file=sys.stderr)
        sys.exit(1)

    dest_hash = calculate_sha256(destination_path)
    if dest_hash is None or dest_hash != src_hash:
        print(
            f"[-] Hash verification FAILED for '{destination_path}' "
            f"(source={src_hash}, dest={dest_hash}). Removing corrupted copy.",
            file=sys.stderr,
        )
        try:
            destination_path.unlink(missing_ok=True)
        except OSError:
            pass
        sys.exit(1)

    print("[+] File successfully processed and hash-verified.")
    print(f"    Source:      {source_path.resolve()}")
    print(f"    Destination: {destination_path.resolve()}")
    print(f"    SHA-256:     {dest_hash}")


if __name__ == "__main__":
    main()
