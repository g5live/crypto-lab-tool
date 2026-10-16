"""G5LIVE Crypto Lab Tool. Offline cryptography exercises; no embedded keys, targets, or room answers."""
import argparse
import base64
import binascii
import hashlib
import hmac
import json
import sys
from pathlib import Path
from xor_lab import read_hex, xor_bytes, describe_bytes, recover_key, generate_practice


def crypto():
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad, unpad
        from Crypto.Util.number import isPrime
    except ImportError as exc:
        raise ValueError('Install the dependency: python -m pip install pycryptodome') from exc
    return AES, pad, unpad, isPrime


def decode(value, encoding):
    try:
        return bytes.fromhex(value) if encoding == 'hex' else base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f'Invalid {encoding} input') from exc


def rsa_decrypt(p, q, e, ciphertext):
    _, _, _, is_prime = crypto()
    if p == q or not is_prime(p) or not is_prime(q):
        raise ValueError('p and q must be distinct primes')
    n = p * q
    if not 1 < e < n or not 0 <= ciphertext < n:
        raise ValueError('Require 1 < e < n and 0 <= ciphertext < n')
    try:
        d = pow(e, -1, (p - 1) * (q - 1))
    except ValueError as exc:
        raise ValueError('e is not invertible modulo phi(n)') from exc
    message = pow(ciphertext, d, n)
    return message.to_bytes(max(1, (message.bit_length() + 7) // 8), 'big')


def aes_cbc(data, key, iv=None, decrypt=False):
    AES, pad, unpad, _ = crypto()
    if len(key) not in (16, 24, 32):
        raise ValueError('AES key must contain 16, 24, or 32 bytes')
    if decrypt and iv is None:
        raise ValueError('Decryption requires an IV')
    cipher = AES.new(key, AES.MODE_CBC, **({} if iv is None else {'iv': iv}))
    if decrypt:
        if not data or len(data) % 16:
            raise ValueError('Ciphertext must contain complete 16-byte blocks')
        try:
            return unpad(cipher.decrypt(data), 16), cipher.iv
        except ValueError as exc:
            raise ValueError('Invalid PKCS#7 padding; check key, IV, and ciphertext') from exc
    return cipher.encrypt(pad(data, 16)), cipher.iv


def flip_iv(token, offset, original, replacement):
    if len(token) < 32 or len(token) % 16:
        raise ValueError('Token must be a 16-byte IV followed by complete ciphertext blocks')
    if not original or len(original) != len(replacement):
        raise ValueError('Original and replacement must have equal, nonzero byte lengths')
    if offset < 0 or offset + len(original) > 16:
        raise ValueError('Replacement must fit within the first plaintext block')
    result = bytearray(token)
    for i, (before, after) in enumerate(zip(original, replacement)):
        result[offset + i] ^= before ^ after
    return bytes(result)


HASH_ALGORITHMS = ('sha256', 'sha512', 'sha3_256', 'blake2b', 'sha1', 'md5')


def hash_file(path, algorithm='sha256'):
    if algorithm not in HASH_ALGORITHMS:
        raise ValueError('Unsupported hash algorithm')
    digest = hashlib.new(algorithm)
    with Path(path).open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def integer(value):
    return int(value, 16) if value.lower().startswith('0x') else int(value, 10)


def prompt_value(label, default=None, validate=None):
    while True:
        entered = input(label + (f' [{default}]' if default is not None else '') + ': ').strip()
        value = entered or default
        if value is None:
            print('Please enter a value.')
            continue
        try:
            if validate:
                validate(value)
            return value
        except (ValueError, OSError) as error:
            print(f'Please check your input: {error}')


def file_path(value):
    path = Path(value).expanduser()
    if not path.is_file():
        raise ValueError('Enter the path to an existing file, without surrounding quotes')
    return path


def interactive_arguments():
    print('\nG5LIVE Crypto Lab Tool — start here')
    print('1. Hash a file / verify a digest\n2. Encrypt a file (AES-CBC)\n3. Decrypt a file (AES-CBC)\n4. Decrypt textbook RSA (known prime factors)\n5. Modify a CBC token IV\n6. Apply a repeating XOR key\n7. Recover XOR key bytes from known text\n8. Generate an XOR practice message\n0. Exit')
    while True:
        choice = input('Choose an operation [1]: ').strip() or '1'
        if choice in ('0', 'q', 'quit', 'exit'):
            return None
        if choice in ('1', '2', '3', '4', '5', '6', '7', '8'):
            break
        print('Choose a number from 0 to 8.')
    if choice == '6':
        print('XOR uses the same operation to encrypt and decrypt. Two hex digits represent one byte.')
        return ['xor', '--data-hex', prompt_value('Data in hex', validate=read_hex),
                '--key-text', prompt_value('Repeating key as text')]
    if choice == '7':
        print('Known text is an assumption. Key length and position are measured in bytes.')
        return ['xor-recover', '--data-hex', prompt_value('Ciphertext in hex', validate=read_hex),
                '--known-text', prompt_value('Known text'),
                '--key-length', prompt_value('Repeating key length in bytes', '5', validate=int),
                '--offset', prompt_value('Known text byte offset', '0', validate=int)]
    if choice == '8':
        print('ASCII practice messages: one character = one byte = two hex digits.')
        print('Answers are hidden unless you choose to show them.')
        length = prompt_value('Message length in characters', '40', validate=int)
        key_length = prompt_value('Key length in characters', '5', validate=int)
        prefix = prompt_value('Known message prefix', 'LAB:')
        alphabet = prompt_value('Key characters: letters, digits or alphanumeric', 'alphanumeric')
        show = input('Show the key and original message? [y/N]: ').strip().lower() == 'y'
        return ['xor-practice', '--characters', length, '--key-length', key_length,
                '--prefix', prefix, '--alphabet', alphabet] + (['--show-answer'] if show else [])
    if choice == '1':
        filename = prompt_value('File path to hash', validate=file_path)
        print('Algorithms: ' + ', '.join(HASH_ALGORITHMS))
        while True:
            algorithm = prompt_value('Algorithm', 'sha256').lower()
            if algorithm in HASH_ALGORITHMS:
                break
            print('Choose one of the listed algorithms.')
        expected = input('Expected hex digest (Enter to calculate only): ').strip()
        return ['hash', '--input', str(file_path(filename)), '--algorithm', algorithm] + (['--expected', expected] if expected else [])
    if choice in ('2', '3'):
        print('Use a raw binary key file of 16, 24 or 32 bytes. The key is not a password or hex text.')
        filename = prompt_value('Plaintext file path' if choice == '2' else 'Binary ciphertext file path', validate=file_path)
        key = prompt_value('Raw binary key file path', validate=file_path)
        iv = input('IV in hex (Enter for a fresh random IV): ').strip() if choice == '2' else prompt_value('IV in hex')
        print('Result data_base64 contains encoded output bytes; iv_hex contains the IV. Decode data_base64 to a binary file before using it as a decryption input.')
        return ['aes-encrypt' if choice == '2' else 'aes-decrypt', '--input', str(file_path(filename)), '--key-file', str(file_path(key))] + (['--iv-hex', iv] if iv else [])
    if choice == '4':
        print('Textbook RSA only: no automatic factoring or OAEP/PKCS#1 padding removal. Integers may be decimal or 0x-prefixed hex.')
        result = ['rsa']
        for name in ('p', 'q', 'e', 'ciphertext'):
            result += ['--' + name, prompt_value(name, validate=integer)]
        return result
    print('Token layout must be IV followed by ciphertext. Replacement applies only inside the first plaintext block.')
    while True:
        encoding = prompt_value('Token encoding', 'hex').lower()
        if encoding in ('hex', 'base64'):
            break
        print('Choose hex or base64.')
    return ['flip-iv', '--token', prompt_value('Token'), '--encoding', encoding,
            '--offset', prompt_value('Byte offset', '0', validate=int),
            '--original-hex', prompt_value('Original plaintext bytes in hex'),
            '--replacement-hex', prompt_value('Replacement plaintext bytes in hex')]


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    interactive = not arguments
    if interactive:
        try:
            arguments = interactive_arguments()
            if arguments is None:
                return 0
        except EOFError:
            print('Input ended. Run with --help for command-line usage.', file=sys.stderr)
            return 0
        except KeyboardInterrupt:
            print('\nCancelled.', file=sys.stderr)
            return 130

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    rsa = commands.add_parser('rsa', help='Textbook RSA with supplied prime factors (no padding)')
    for name in ('p', 'q', 'e', 'ciphertext'):
        rsa.add_argument('--' + name, type=integer, required=True)
    for name in ('aes-encrypt', 'aes-decrypt'):
        aes = commands.add_parser(name, help='Offline AES-CBC with PKCS#7 padding')
        aes.add_argument('--input', type=Path, required=True)
        aes.add_argument('--key-file', type=Path, required=True, help='Raw binary AES key')
        aes.add_argument('--iv-hex', required=name == 'aes-decrypt')
    flip = commands.add_parser('flip-iv', help='Modify first-block plaintext in an IV-prefixed CBC token')
    flip.add_argument('--token', required=True)
    flip.add_argument('--encoding', choices=('hex', 'base64'), default='hex')
    flip.add_argument('--offset', type=int, required=True)
    flip.add_argument('--original-hex', required=True)
    flip.add_argument('--replacement-hex', required=True)
    hashing = commands.add_parser('hash', help='Hash a file or verify an expected digest')
    hashing.add_argument('--input', type=Path, required=True)
    hashing.add_argument('--algorithm', choices=HASH_ALGORITHMS, default='sha256')
    hashing.add_argument('--expected', help='Expected hexadecimal digest; mismatch exits with code 1')
    xor = commands.add_parser('xor', help='Encrypt or decrypt bytes with a repeating XOR key')
    xor.add_argument('--data-hex', required=True, help='Input bytes as hex pairs')
    keys = xor.add_mutually_exclusive_group(required=True)
    keys.add_argument('--key-text', help='Key text, encoded as UTF-8')
    keys.add_argument('--key-hex', help='Key bytes as hex pairs')
    recovery = commands.add_parser('xor-recover', help='Derive XOR key bytes from assumed known text')
    recovery.add_argument('--data-hex', required=True)
    recovery.add_argument('--known-text', required=True)
    recovery.add_argument('--key-length', type=int, required=True, help='Repeating key length in bytes')
    recovery.add_argument('--offset', type=int, default=0, help='Known text position in bytes (default: 0)')
    practice = commands.add_parser('xor-practice', help='Generate an offline repeating-key XOR exercise')
    lengths = practice.add_mutually_exclusive_group(required=True)
    lengths.add_argument('--characters', type=int, help='ASCII message characters, including the prefix')
    lengths.add_argument('--hex-length', type=int, help='Ciphertext hex digits; must be a positive even number')
    practice.add_argument('--key-length', type=int, default=5, help='ASCII key characters (default: 5)')
    practice.add_argument('--prefix', default='LAB:', help='Known ASCII prefix (default: LAB:)')
    practice.add_argument('--alphabet', choices=('letters', 'digits', 'alphanumeric'), default='alphanumeric')
    practice.add_argument('--show-answer', action='store_true', help='Include the key and original message')
    args = parser.parse_args(arguments)
    try:
        if args.command == 'xor':
            data = read_hex(args.data_hex)
            key = args.key_text.encode('utf-8') if args.key_text is not None else read_hex(args.key_hex)
            result = {'output': describe_bytes(xor_bytes(data, key)), 'key_length_bytes': len(key)}
        elif args.command == 'xor-recover':
            result = recover_key(read_hex(args.data_hex), args.known_text.encode('utf-8'), args.key_length, args.offset)
        elif args.command == 'xor-practice':
            if args.hex_length is not None and (args.hex_length <= 0 or args.hex_length % 2):
                raise ValueError('Hex length must be positive and even: two hex digits represent one byte')
            length = args.characters if args.characters is not None else args.hex_length // 2
            plain, key, ciphertext = generate_practice(length, args.key_length, args.prefix, args.alphabet)
            result = {'ciphertext_hex': ciphertext.hex(), 'message_characters': len(plain),
                      'ciphertext_bytes': len(ciphertext), 'hex_digits': len(ciphertext) * 2,
                      'key_length_characters': len(key), 'known_prefix': args.prefix,
                      'note': 'Repeating-key XOR learning exercise, not secure message encryption. Save this ciphertext if you want to return to it; a fresh run creates a new exercise.'}
            if args.show_answer:
                result['answer'] = {'key_text': key.decode('ascii'), 'plaintext': plain.decode('ascii')}
        elif args.command == 'hash':
            digest = hash_file(args.input, args.algorithm)
            result = {'algorithm': args.algorithm, 'digest': digest}
            if args.expected is not None:
                expected = decode(args.expected, 'hex').hex()
                if len(expected) != len(digest):
                    raise ValueError('Expected digest has the wrong length for this algorithm')
                result['matches'] = hmac.compare_digest(digest, expected)
                print(json.dumps(result, indent=2 if interactive else None))
                return 0 if result['matches'] else 1
        elif args.command == 'rsa':
            result = {'plaintext_hex': rsa_decrypt(args.p, args.q, args.e, args.ciphertext).hex()}
        elif args.command.startswith('aes-'):
            data, iv = aes_cbc(args.input.read_bytes(), args.key_file.read_bytes(),
                               decode(args.iv_hex, 'hex') if args.iv_hex is not None else None,
                               args.command == 'aes-decrypt')
            result = {'data_base64': base64.b64encode(data).decode(), 'iv_hex': iv.hex()}
        else:
            token = flip_iv(decode(args.token, args.encoding), args.offset,
                            decode(args.original_hex, 'hex'), decode(args.replacement_hex, 'hex'))
            result = {'token': token.hex() if args.encoding == 'hex' else base64.b64encode(token).decode()}
        print(json.dumps(result, indent=2 if interactive else None))
        return 0
    except (ValueError, OSError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
