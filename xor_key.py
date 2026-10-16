from itertools import cycle

ciphertext_hex = (
    "1c1c01041963730f31352a3a386e24356b3d32392b6f6b0d323c22243f6373"
    "1a0d0c302d3b2b1a292a3a38282c2f222d2a112d282c31202d2d2e24352e60"
)

ciphertext = bytes.fromhex(ciphertext_hex)

known_plaintext = b"ORDER:"

key = bytes(c ^ p for c, p in zip(ciphertext, known_plaintext))

decrypted_message = bytes(c ^ k for c, k in zip(ciphertext, cycle(key)))
print(decrypted_message.decode())

