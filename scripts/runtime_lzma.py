"""Decompress the pinned frida-server .xz archive (standard library only)."""
import lzma
import shutil
import sys


def main():
    if len(sys.argv) != 3:
        print("usage: runtime_lzma.py <input.xz> <output>", file=sys.stderr)
        return 2
    with lzma.open(sys.argv[1], "rb") as src, open(sys.argv[2], "wb") as dst:
        shutil.copyfileobj(src, dst, 1024 * 1024)
    return 0


if __name__ == "__main__":
    sys.exit(main())
