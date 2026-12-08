import unittest

import abi_extract


class TupleSignatureTests(unittest.TestCase):
    def test_tuple_array_signature(self):
        entry = {
            'type': 'function',
            'name': 'submit',
            'inputs': [
                {'type': 'tuple[]', 'components': [{'type': 'address'}, {'type': 'uint256'}]},
            ],
        }
        self.assertEqual(abi_extract.signature(entry), 'submit((address,uint256)[])')

    def test_nested_tuple_signature(self):
        entry = {
            'type': 'function',
            'name': 'batch',
            'inputs': [
                {
                    'type': 'tuple',
                    'components': [
                        {'type': 'bytes32'},
                        {'type': 'tuple', 'components': [{'type': 'uint256'}, {'type': 'bool'}]},
                    ],
                },
            ],
        }
        self.assertEqual(abi_extract.signature(entry), 'batch((bytes32,(uint256,bool)))')


if __name__ == '__main__':
    unittest.main()
