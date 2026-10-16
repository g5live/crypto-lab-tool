# 1. The key recovered from XORing "ORDER:" with the first 6 bytes of message 1
key = b"SNEAKY"

# 2. The second hex string containing the actual flag target
cipher_hex = "1c1c01041963730f31352a3a386e24356b3d32392b6f6b0d323c22243f63731a0d0c302d3b251a202a3a38282c2f222d2a112d282c31282d2d2a24352608"
cipher_bytes = bytes.fromhex(cipher_hex)

# 3. Decrypt using the repeating 6-byte key
decrypted = bytearray()
for i in range(len(cipher_bytes)):
    decrypted.append(cipher_bytes[i] ^ key[i % len(key)])

print(f"Flag Plaintext: {decrypted.decode('ascii')}")
