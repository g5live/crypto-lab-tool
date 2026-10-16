import io
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch
from crypto_tool import main

class InteractiveTests(unittest.TestCase):
    def run_menu(self,answers):
        output=io.StringIO()
        with patch('builtins.input',side_effect=answers),redirect_stdout(output),redirect_stderr(io.StringIO()):
            code=main([])
        return code,output.getvalue()
    def test_hash_default_invalid_choice_and_paths_with_spaces(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'file with spaces';p.write_bytes(b'abc')
            code,out=self.run_menu(['wrong','1',str(p),'',''])
            self.assertEqual(code,0);self.assertIn('ba7816bf',out)
    def test_rsa_menu(self):
        code,out=self.run_menu(['4','bad','61','53','17','2790'])
        self.assertEqual(code,0);self.assertIn('"41"',out)
    def test_aes_menu_and_error(self):
        with tempfile.TemporaryDirectory() as d:
            data=Path(d)/'plain';data.write_bytes(b'hello')
            key=Path(d)/'key';key.write_bytes(b'k'*16)
            code,out=self.run_menu(['2',str(data),str(key),''])
            self.assertEqual(code,0);self.assertIn('data_base64',out)
            self.assertEqual(self.run_menu(['3',str(data),str(key),'00'])[0],2)
    def test_flip_menu(self):
        code,out=self.run_menu(['5','','00'*32,'','30','31'])
        self.assertEqual(code,0);self.assertIn('0100',out)
    def test_exit_eof_and_cancel(self):
        for event,expected in [('0',0),(EOFError(),0),(KeyboardInterrupt(),130)]:
            self.assertEqual(self.run_menu([event])[0],expected)
