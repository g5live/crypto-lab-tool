"""Offline repeating-key XOR exercises using bytes, not text code points."""
import secrets
import string

MAX_BYTES = 65536


def read_hex(value):
    if len(value) > MAX_BYTES * 3:
        raise ValueError('Hex input is too long (maximum 65536 bytes)')
    try:
        data = bytes.fromhex(value)
    except ValueError as error:
        raise ValueError('Use pairs of hex digits: two digits represent one byte') from error
    if not data or len(data) > MAX_BYTES:
        raise ValueError('Supply between 1 and 65536 bytes')
    return data


def xor_bytes(data, key):
    if not key:
        raise ValueError('The key cannot be empty')
    if len(data) > MAX_BYTES or len(key) > MAX_BYTES:
        raise ValueError('Data and keys must not exceed 65536 bytes')
    return bytes(value ^ key[index % len(key)] for index, value in enumerate(data))


def describe_bytes(data):
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        text = None
    return {'hex': data.hex(), 'utf8': text, 'bytes': len(data), 'hex_digits': len(data) * 2}


def recover_key(ciphertext, known_text, key_length, offset=0):
    if not 1 <= key_length <= MAX_BYTES:
        raise ValueError('Key length must be between 1 and 65536 bytes')
    if not known_text or offset < 0 or offset + len(known_text) > len(ciphertext):
        raise ValueError('Known text must fit inside the ciphertext at the chosen byte offset')
    key = [None] * key_length
    for index, plain in enumerate(known_text):
        position = offset + index
        slot = position % key_length
        derived = ciphertext[position] ^ plain
        if key[slot] is not None and key[slot] != derived:
            raise ValueError('The known text conflicts with the chosen repeating key length')
        key[slot] = derived
    complete = all(value is not None for value in key)
    result = {'key_length_bytes': key_length,
              'key_pattern_hex': ' '.join('??' if value is None else f'{value:02x}' for value in key),
              'complete': complete,
              'note': 'These key bytes depend on your assumed text, its position and the key length; they are not independently confirmed.'}
    if complete:
        result['key'] = describe_bytes(bytes(key))
        result['plaintext'] = describe_bytes(xor_bytes(ciphertext, bytes(key)))
    return result


def generate_practice(message_length, key_length, prefix='LAB:', alphabet='alphanumeric'):
    if not 1 <= message_length <= MAX_BYTES or not 1 <= key_length <= MAX_BYTES:
        raise ValueError('Message and key lengths must be between 1 and 65536')
    if not prefix.isascii() or len(prefix) > message_length:
        raise ValueError('Use an ASCII prefix that fits inside the message')
    choices = {'letters': string.ascii_letters, 'digits': string.digits,
               'alphanumeric': string.ascii_letters + string.digits}
    if alphabet not in choices:
        raise ValueError('Choose letters, digits or alphanumeric for key characters')
    plain = (prefix + ''.join(secrets.choice(string.ascii_letters + ' ') for _ in range(message_length - len(prefix)))).encode('ascii')
    key = ''.join(secrets.choice(choices[alphabet]) for _ in range(key_length)).encode('ascii')
    return plain, key, xor_bytes(plain, key)
