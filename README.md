# abi-selector-extract

Extract Ethereum function selectors and event topics from an ABI JSON file without network access.

## Quick start

```sh
python abi_extract.py examples/token.abi.json --selectors
```

```text
0x095ea7b3  approve(address,uint256)
0x70a08231  balanceOf(address)
0xa9059cbb  transfer(address,uint256)
```

Event topics use the full 32-byte Keccak-256 hash:

```sh
python abi_extract.py examples/token.abi.json --events
```

```text
0xddf252ad...  Transfer(address,address,uint256)
```

## How it works

The tool reads a JSON array, canonicalizes each function or event signature, and hashes it with a local Keccak-256 implementation. Function selectors are the first four bytes. Event topics are the full hash. Tuple parameters are expanded from their `components` array, including tuple arrays.

No RPC endpoint is contacted. ABI files can be copied from a block explorer, a build artifact, or an on-chain verifier response.

## Options

| Flag | Purpose |
| --- | --- |
| `--selectors` | Print function selectors only |
| `--events` | Print event topics only |
| `--json` | Emit structured JSON |

When neither selector nor event flag is given, both sections are printed.

## Output

Text output is two columns: hash then canonical signature. JSON output keeps signatures beside their hashes:

```json
{
  "selectors": [
    {
      "signature": "transfer(address,uint256)",
      "selector": "0xa9059cbb"
    }
  ]
}
```

## Project layout

```text
abi_extract.py          CLI and Keccak-256
examples/token.abi.json small ABI fixture
tests/                  unittest coverage
```

## Development and tests

```sh
python -m unittest discover -s tests -v
python -m py_compile abi_extract.py
```

## Limitations

Anonymous events have no topic0 in Ethereum logs, but their signature hash is still shown here. Malformed ABI roots exit with status 2. The implementation targets standard JSON ABI files and does not parse Solidity source.

## License

MIT
