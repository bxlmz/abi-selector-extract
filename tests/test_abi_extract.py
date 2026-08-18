import json
import tempfile
import unittest
from pathlib import Path

import abi_extract

TRANSFER_ABI = [
    {
        'type': 'function',
        'name': 'transfer',
        'inputs': [
            {'name': 'to', 'type': 'address'},
            {'name': 'amount', 'type': 'uint256'},
        ],
        'outputs': [{'name': '', 'type': 'bool'}],
    },
    {
        'type': 'event',
        'name': 'Transfer',
        'inputs': [
            {'name': 'from', 'type': 'address', 'indexed': True},
            {'name': 'to', 'type': 'address', 'indexed': True},
            {'name': 'amount', 'type': 'uint256', 'indexed': False},
        ],
    },
]


class KeccakTests(unittest.TestCase):
    def test_empty_vector(self):
        digest = abi_extract.keccak256(b'').hex()
        self.assertEqual(digest, 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470')


class SignatureTests(unittest.TestCase):
    def test_transfer_selector(self):
        entry = TRANSFER_ABI[0]
        self.assertEqual(abi_extract.signature(entry), 'transfer(address,uint256)')
        self.assertEqual(
            abi_extract.collect([entry], 'function'),
            [('transfer(address,uint256)', '0xa9059cbb')],
        )

    def test_transfer_topic(self):
        entry = TRANSFER_ABI[1]
        expected = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef'
        self.assertEqual(
            abi_extract.collect([entry], 'event'),
            [('Transfer(address,address,uint256)', expected)],
        )


class LoadAbiTests(unittest.TestCase):
    def test_load_array(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'token.abi.json'
            path.write_text(json.dumps(TRANSFER_ABI), encoding='utf-8')
            loaded = abi_extract.load_abi(path)
        self.assertEqual(len(loaded), 2)

    def test_reject_non_array(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bad.json'
            path.write_text('{}', encoding='utf-8')
            with self.assertRaises(ValueError):
                abi_extract.load_abi(path)


if __name__ == '__main__':
    unittest.main()
