#!/usr/bin/env python3

from binascii import hexlify
import hashlib


if __name__ == "__main__":
    with open("./SQLExec.dll", "rb") as dll_file:
        file_bytes = dll_file.read()
        hasher = hashlib.new("SHA512")
        hasher.update(file_bytes)

        hex_file_bytes = (b"0x" + hexlify(file_bytes)).decode()
        file_hash = "0x" + hasher.hexdigest()

        indent = 2
        indent_size = 4
        line_len = 120 - (indent * indent_size) - 8 # Try have maximum of 120 char lines.

        print(f"{" " * indent * indent_size}const string sqlExec =")
        for line in [hex_file_bytes[i:i+line_len] for i in range(0, len(hex_file_bytes), line_len)]:
            print(f"{" " * (indent + 1) * indent_size}\"{line}\"{" +" if len(line) == line_len else ";"}")

        print(f"\n{" " * indent * indent_size} const string sqlExecHash =")
        for line in [file_hash[i:i+line_len] for i in range(0, len(file_hash), line_len)]:
            print(f"{" " * (indent + 1) * indent_size}\"{line}\"{" +" if len(line) == line_len else ";"}")


