'''Extract Ethereum selectors and event topics from ABI JSON.'''
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

MASK = (1 << 64) - 1
RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rol(value: int, shift: int) -> int:
    if shift == 0:
        return value & MASK
    return ((value << shift) | (value >> (64 - shift))) & MASK


def _keccak_f(state: list[int]) -> None:
    for rc in RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(state[x + 5 * y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                i = x + 5 * y
                state[i] = (b[i] ^ ((~b[(x + 1) % 5 + 5 * y] & MASK) & b[(x + 2) % 5 + 5 * y])) & MASK
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)
    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], 'little')
        _keccak_f(state)
    return b''.join(state[i].to_bytes(8, 'little') for i in range(4))


def canonical_type(param: dict[str, Any]) -> str:
    raw = str(param.get('type', ''))
    if raw.startswith('tuple'):
        suffix = raw[5:]
        components = param.get('components', [])
        inner = ','.join(canonical_type(item) for item in components)
        return '(' + inner + ')' + suffix
    return raw


def signature(entry: dict[str, Any]) -> str:
    name = str(entry.get('name', ''))
    inputs = entry.get('inputs', [])
    types = ','.join(canonical_type(item) for item in inputs)
    return name + '(' + types + ')'


def collect(abi: list[dict[str, Any]], kind: str) -> list[tuple[str, str]]:
    results = []
    for entry in abi:
        if entry.get('type') != kind:
            continue
        sig = signature(entry)
        digest = keccak256(sig.encode('utf-8')).hex()
        value = '0x' + (digest[:8] if kind == 'function' else digest)
        results.append((sig, value))
    return sorted(results, key=lambda item: item[0])


def load_abi(path: Path) -> list[dict[str, Any]]:
    with path.open('r', encoding='utf-8') as handle:
        data = json.load(handle)
    if not isinstance(data, list):
        raise ValueError('ABI root must be a JSON array')
    return [item for item in data if isinstance(item, dict)]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='abiextract', description='Extract selectors and event topics from ABI JSON.')
    parser.add_argument('abi', type=Path, help='Path to ABI JSON file')
    parser.add_argument('--selectors', action='store_true', help='Print function selectors')
    parser.add_argument('--events', action='store_true', help='Print event topics')
    parser.add_argument('--json', action='store_true', help='Emit structured JSON')
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        abi = load_abi(args.abi)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f'abiextract: {exc}', file=sys.stderr)
        return 2
    show_selectors = args.selectors or not (args.selectors or args.events)
    show_events = args.events or not (args.selectors or args.events)
    payload: dict[str, list[dict[str, str]]] = {}
    if show_selectors:
        payload['selectors'] = [
            {'signature': sig, 'selector': value}
            for sig, value in collect(abi, 'function')
        ]
    if show_events:
        payload['events'] = [
            {'signature': sig, 'topic': value}
            for sig, value in collect(abi, 'event')
        ]
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0
    if show_selectors:
        for item in payload['selectors']:
            print(item['selector'] + '  ' + item['signature'])
    if show_events:
        for item in payload['events']:
            print(item['topic'] + '  ' + item['signature'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
