import string

# List of hex strings you want to test
hex_inputs = [
    "1c1c01041963730f31352a3a386e24356b3d32392b62b1a292a3a38282c2f222d2a112d282c31202d2d2e24352e60",
    # Add more hex strings here...
]

known_flag_start = (b"ORDER:")
# The server code selects key characters from ascii letters + digits
valid_key_chars = (string.ascii_letters + string.digits).encode("ascii")

for hex_str in hex_inputs:
    try:
        cipher_bytes = bytes.fromhex(hex_str)
    except ValueError:
        continue  # Skip invalid hex strings

    # Step 1: Derive the first 4 bytes of the key using known prefix "THM{"
    key_6bytes = bytearray()
    for i in range(len(known_flag_start)):
        key_6bytes.append(cipher_bytes[i] ^ known_flag_start[i])

    # Step 2: Try all possible 5th key characters from valid_key_chars
    for candidate_byte in valid_key_chars:
        full_key_bytes = key_6bytes + bytes([candidate_byte])

        # Step 3: Decrypt using the 5-byte repeating key
        decrypted_bytes = bytearray()
        for i in range(len(cipher_bytes)):
            decrypted_bytes.append(
                cipher_bytes[i] ^ full_key_bytes[i % len(full_key_bytes)]
            )

        # Step 4: Check if the resulting flag ends with '}' and is valid ASCII
        if decrypted_bytes.endswith(b""):
            try:
                decrypted_text = decrypted_bytes.decode("ascii")
                key_text = full_key_bytes.decode("ascii")

                print(f"[+] Match Found!")
                print(f"    Hex String: {hex_str[:20]}...")
                print(f"    Key:        {key_text}")
                print(f"    Flag:       {decrypted_text}\n")
                break  # Stop trying 5th-byte candidates once found
            except UnicodeDecodeError:
                continue
