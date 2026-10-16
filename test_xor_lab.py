import io
import json
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch
from crypto_tool import main
from xor_lab import xor_bytes, read_hex, generate_practice, recover_key

class XorTests(unittest.TestCase):
    def run_cli(self, arguments):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            code = main(arguments)
        return code, json.loads(output.getvalue()) if code == 0 else None

    def test_known_vector_and_roundtrip(self):
        self.assertEqual(xor_bytes(b'hello', b'key').hex(), '030015070a')
        data = bytes(range(256))
        self.assertEqual(xor_bytes(xor_bytes(data, b'abc'), b'abc'), data)
        with self.assertRaises(ValueError): xor_bytes(b'hello', b'')

    def test_key_recovery_with_offset_and_partial_evidence(self):
        data = xor_bytes(b'xxhello world', b'key')
        recovered = recover_key(data, b'hello', 3, 2)
        self.assertTrue(recovered['complete'])
        self.assertEqual(recovered['key']['utf8'], 'key')
        self.assertEqual(recovered['plaintext']['utf8'], 'xxhello world')
        partial = recover_key(data, b'xx', 5)
        self.assertFalse(partial['complete'])
        self.assertIn('??', partial['key_pattern_hex'])
        self.assertNotIn('plaintext', partial)

    def test_invalid_assumptions(self):
        for args in [(b'aaa', b'abc', 1), (b'aa', b'abc', 3), (b'a', b'a', 0), (b'a', b'a', 1, -1)]:
            with self.assertRaises(ValueError): recover_key(*args)
        for value in ['', 'a', 'zz']:
            with self.assertRaises(ValueError): read_hex(value)

    def test_generator_lengths_and_alphabets(self):
        for alphabet in ['letters', 'digits', 'alphanumeric']:
            plain, key, data = generate_practice(40, 6, 'LAB:', alphabet)
            self.assertEqual(len(plain), 40)
            self.assertEqual(len(key), 6)
            self.assertEqual(len(data.hex()), 80)
            self.assertEqual(xor_bytes(data, key), plain)
            self.assertTrue(plain.startswith(b'LAB:'))
            if alphabet == 'digits': self.assertTrue(key.isdigit())
        for args in [(0, 5), (10, 0), (2, 5), (65537, 5), (10, 5, '£')]:
            with self.assertRaises(ValueError): generate_practice(*args)

    def test_cli_hex_length_answer_and_unicode_bytes(self):
        code, result = self.run_cli(['xor-practice', '--hex-length', '80'])
        self.assertEqual(code, 0)
        self.assertEqual(result['hex_digits'], 80)
        self.assertNotIn('answer', result)
        _, result = self.run_cli(['xor-practice', '--characters', '12', '--show-answer'])
        self.assertEqual(len(result['answer']['plaintext']), 12)
        self.assertEqual(self.run_cli(['xor-practice', '--hex-length', '9'])[0], 2)
        _, result = self.run_cli(['xor', '--data-hex', '00', '--key-text', 'é'])
        self.assertEqual(result['key_length_bytes'], 2)
        self.assertIsNone(result['output']['utf8'])

    def test_cli_supplied_key_and_recovery(self):
        _, result = self.run_cli(['xor', '--data-hex', '030015070a', '--key-hex', '6b6579'])
        self.assertEqual(result['output']['utf8'], 'hello')
        _, result = self.run_cli(['xor-recover', '--data-hex', '030015070a', '--known-text', 'hello', '--key-length', '3'])
        self.assertEqual(result['key']['utf8'], 'key')

    def test_interactive_modes(self):
        for answers in [['6', '030015070a', 'key'], ['7', '030015070a', 'hello', '3', '0'], ['8', '40', '5', 'LAB:', 'digits', 'y']]:
            with patch('builtins.input', side_effect=answers), redirect_stdout(io.StringIO()):
                self.assertEqual(main([]), 0)
