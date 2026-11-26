<img src="assets/brand/g5live.svg" width="480" alt="G5LIVE — Build · Understand · Apply">

# Crypto Lab Tool

An offline Python tool that grew from my TryHackMe cryptography exercises. It brings RSA, AES-CBC, IV modification and file hashing into one place so I can understand the operations and check the results.

**Build · Understand · Apply.** The current RSA/CBC modes are learning exercises. Authenticated file encryption is still planned; use established tools for protecting personal documents.

## Get started

From this project directory, create a virtual environment and install PyCryptodome:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python crypto_tool.py
```

Choose an operation from the menu, follow the prompts and choose `0` to exit. Enter paths with spaces without surrounding quotes. In PyCharm, run `crypto_tool.py` using the project's virtual environment.

Use `python crypto_tool.py --help` for command-line options. Results are printed as JSON. The tool works locally and makes no network requests.

## Current operations

| Operation | What it does |
|---|---|
| `rsa` | Decrypts textbook RSA when the prime factors and public exponent are supplied |
| `aes-encrypt` / `aes-decrypt` | Encrypts or decrypts local bytes using AES-CBC and padding |
| `flip-iv` | Changes selected bytes in the first plaintext block by modifying a supplied IV |
| `hash` | Calculates a file digest or compares it with an expected value |

### Hash or verify a file

```bash
python crypto_tool.py hash --input example.bin
python crypto_tool.py hash --input example.bin --expected EXPECTED_SHA256_HEX
```

SHA-256 is the default. SHA-512, SHA3-256 and BLAKE2b are available; MD5/SHA-1 remain for legacy checksums. Hashes are one-way: this tool does not decrypt or crack them. Verification returns `0` for a match, `1` for a mismatch and `2` for invalid input or a file error.

### Work through RSA and AES exercises

```bash
python crypto_tool.py rsa --p 61 --q 53 --e 17 --ciphertext 2790
python crypto_tool.py aes-encrypt --input message.bin --key-file key.bin
python crypto_tool.py aes-decrypt --input ciphertext.bin --key-file key.bin --iv-hex YOUR_IV_HEX
```

The RSA example returns plaintext hex `41` (ASCII A). It uses known factors; factoring, standard RSA key files and OAEP/PKCS#1 padding are not supported.

AES keys are raw binary files of exactly 16, 24 or 32 bytes, not passwords. Encryption generates a random IV unless supplied explicitly. Output contains `data_base64` and `iv_hex`; decode the Base64 ciphertext to a binary file before using it as decryption input. Decrypted bytes are also returned as Base64. Treat output containing plaintext as sensitive.

### Explore IV modification

```bash
python crypto_tool.py flip-iv --token YOUR_TOKEN --encoding hex --offset 0 --original-hex 30 --replacement-hex 31
```

The token must contain `IV || ciphertext`. This example changes an assumed first-block ASCII `0` to `1`; it does not discover or verify the original plaintext. CBC has no built-in tamper protection, and valid padding does not prove a correct key or message.

## Next steps

- Add authenticated AES-GCM file encryption/decryption and a versioned file format.
- Add direct binary output and safe file handling.
- Add standard RSA key files and OAEP support.
- Expand malformed-input, wrong-key and tampering tests before wider use.

## Development and tests

```bash
python -m unittest discover -v
```

The reusable tool has no embedded room answers and makes no network requests. Separate room-specific practice scripts remain local reference material; they are not imported or run by the tool.

Part of the G5LIVE app family. See the [brand guide](assets/brand/BRAND.md) and [release-readiness notes](docs/RELEASE_READINESS.md).

## Repeating-key XOR exercises

The menu now includes applying a supplied XOR key, deriving key bytes from assumed known text, and generating practice messages. These operations work offline. Your separate room scripts are left unchanged.

```bash
# Apply a supplied text key (the same operation encrypts and decrypts)
python crypto_tool.py xor --data-hex 030015070a --key-text key

# Recover key positions using a known prefix and assumed key length
python crypto_tool.py xor-recover --data-hex 030015070a --known-text hello --key-length 3

# Generate a 40-character ASCII message with a five-character key
python crypto_tool.py xor-practice --characters 40 --key-length 5 --prefix LAB:

# Alternatively choose ciphertext hex length; include answers for a worked example
python crypto_tool.py xor-practice --hex-length 80 --key-length 6 --show-answer
```

Two hex digits represent one byte. Generated messages and keys use ASCII, so one character is one byte; UTF-8 text supplied to other modes can use more than one byte per character. Hex input allows whitespace, which is not counted as hex digits. Message lengths include the known prefix. Inputs and generated messages are limited to 65,536 bytes.

Recovery shows unknown key positions as `??`; it decrypts the full message only when every key position has been derived. Contradictory assumptions are rejected. A complete candidate key still depends on your supplied text, offset and key length; readable output is not proof it is correct. Automatic searching for unknown characters is not included yet.

Practice answers are omitted unless `--show-answer` is selected. Each run generates a fresh exercise; save the output if needed. Repeating-key XOR is for learning, not protecting personal information.
