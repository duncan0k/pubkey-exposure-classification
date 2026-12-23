#!/usr/bin/env python3
"""BIP 362 reference implementation; Python 3.7+, standard library only.

SPDX-License-Identifier: BSD-2-Clause OR CC0-1.0
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Optional


#: Release of this repository; also written to test_vectors.json.
RELEASE = 'v0.9.0'


class Level(str, Enum):
    EXPOSED_AT_REST = "EXPOSED_AT_REST"
    EXPOSED_ON_SPEND = "EXPOSED_ON_SPEND"
    NOT_EXPOSED = "NOT_EXPOSED"
    UNDETERMINED = "UNDETERMINED"


ACTION = {
    Level.EXPOSED_AT_REST: "MIGRATE",
    Level.EXPOSED_ON_SPEND: "SWEEP_WHEN_SPENDING",
    Level.NOT_EXPOSED: "NONE",
    Level.UNDETERMINED: "VERIFY",
}


def recommended_action(level: Level) -> str:
    return ACTION[level]


_RL = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
_RR = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]
_SL = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
_SR = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]
_KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
_KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
_M32 = 0xFFFFFFFF


def _rmd_f(j: int, x: int, y: int, z: int) -> int:
    if j == 0:
        return x ^ y ^ z
    if j == 1:
        return (x & y) | (~x & z)
    if j == 2:
        return (x | ~y) ^ z
    if j == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def _rol(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & _M32


def ripemd160_py(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160, for builds whose OpenSSL lacks it."""
    msg = bytes(data) + b"\x80"
    msg += b"\x00" * ((56 - len(msg)) % 64) + (8 * len(data)).to_bytes(8, "little")
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    for off in range(0, len(msg), 64):
        x = [int.from_bytes(msg[off + 4 * i : off + 4 * i + 4], "little") for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            r = j // 16
            t = _rol((al + _rmd_f(r, bl, cl, dl) + x[_RL[j]] + _KL[r]) & _M32, _SL[j])
            al, bl, cl, dl, el = el, (t + el) & _M32, bl, _rol(cl, 10), dl
            t = _rol((ar + _rmd_f(4 - r, br, cr, dr) + x[_RR[j]] + _KR[r]) & _M32, _SR[j])
            ar, br, cr, dr, er = er, (t + er) & _M32, br, _rol(cr, 10), dr
        h = [
            (h[1] + cl + dr) & _M32,
            (h[2] + dl + er) & _M32,
            (h[3] + el + ar) & _M32,
            (h[4] + al + br) & _M32,
            (h[0] + bl + cr) & _M32,
        ]
    return b"".join(v.to_bytes(4, "little") for v in h)


def _hashlib_ripemd160() -> bool:
    try:
        hashlib.new("ripemd160")
    except ValueError:
        return False
    return True


#: Some OpenSSL 3 builds drop RIPEMD-160 from hashlib; fall back to ours then.
HAVE_HASHLIB_RIPEMD160 = _hashlib_ripemd160()


def ripemd160(data: bytes) -> bytes:
    if HAVE_HASHLIB_RIPEMD160:
        return hashlib.new("ripemd160", data).digest()
    return ripemd160_py(data)


def hash160(data: bytes) -> bytes:
    """RIPEMD-160 of SHA-256, as committed to by P2PKH and P2WPKH."""
    return ripemd160(hashlib.sha256(data).digest())



_P = 2**256 - 2**32 - 977


def _lift_x(x):
    if not 0 <= x < _P:
        return None
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if y * y % _P != y2:
        return None
    return y if y % 2 == 0 else _P - y


def key_x(key: bytes) -> Optional[bytes]:
    """Validate an SEC or BIP 340 encoding and return its x-coordinate."""
    if len(key) == 32:
        return key if _lift_x(int.from_bytes(key, 'big')) is not None else None
    if len(key) not in (33, 65):
        return None
    x = key[1:33]
    if _lift_x(int.from_bytes(x, 'big')) is None:
        return None
    if len(key) == 33:
        return x if key[0] in (2, 3) else None
    if key[0] not in (4, 6, 7):
        return None
    y = int.from_bytes(key[33:], 'big')
    if y >= _P or (y * y - pow(int.from_bytes(x, 'big'), 3, _P) - 7) % _P:
        return None
    if key[0] in (6, 7) and key[0] != 6 + y % 2:
        return None
    return x


def key_encodings(x: bytes):
    """Return all six SEC encodings of the points with this x-coordinate."""
    y = _lift_x(int.from_bytes(x, 'big'))
    if len(x) != 32 or y is None:
        raise ValueError('invalid x-coordinate')
    even = y.to_bytes(32, 'big')
    odd = (_P - y).to_bytes(32, 'big')
    return (b'\x02' + x, b'\x03' + x,
            b'\x04' + x + even, b'\x04' + x + odd,
            b'\x06' + x + even, b'\x07' + x + odd)


def instructions(script):
    """Yield (opcode, pushed bytes or None), stopping at an incomplete push."""
    pos = 0
    while pos < len(script):
        op = script[pos]
        pos += 1
        if op <= 78:
            size = op
            if op >= 76:
                width = {76: 1, 77: 2, 78: 4}[op]
                if pos + width > len(script):
                    return
                size = int.from_bytes(script[pos:pos + width], 'little')
                pos += width
            if pos + size > len(script):
                return
            yield op, script[pos:pos + size]
            pos += size
        else:
            yield op, None


def _published_key_x(data, include_xonly=False):
    if len(data) in (33, 65) or (include_xonly and len(data) == 32):
        return key_x(data)
    return None


def _pushed_key_xs(script, include_xonly=False):
    for _, data in instructions(script):
        if data is not None:
            x = _published_key_x(data, include_xonly)
            if x is not None:
                yield x


def _revealed_script_key_xs(script, *, leaf=False):
    # The script bytes are also a scriptSig push or a witness element.
    x = _published_key_x(script)
    if x is not None:
        yield x
    yield from _pushed_key_xs(script, include_xonly=leaf)


def _small_int(op):
    if op == 0:
        return 0
    if 81 <= op <= 96:
        return op - 80
    return None


def _witness_program(script):
    if 4 <= len(script) <= 42:
        version = _small_int(script[0])
        if version is not None and script[1] == len(script) - 2:
            return version, script[2:]
    return None


@dataclass(frozen=True)
class ScriptType:
    name: str
    commitment: bytes = b''
    keys: tuple = ()
    p2mr_pre_activation: bool = False


def recognize(script: bytes, bip360_active=False) -> ScriptType:
    if script.startswith(b'\x6a'):
        return ScriptType('unclassified')
    wp = _witness_program(script)
    if wp is not None:
        version, program = wp
        if version == 0:
            return ScriptType({20: 'P2WPKH', 32: 'P2WSH'}.get(len(program),
                              'unclassified'), program)
        if version == 1 and len(program) == 32:
            return ScriptType('P2TR', keys=(program,))
        if version == 2 and len(program) == 32:
            return ScriptType('P2MR', program, p2mr_pre_activation=not bip360_active)
        return ScriptType('unknown')
    if len(script) == 25 and script[:3] == b'\x76\xa9\x14' and script[-2:] == b'\x88\xac':
        return ScriptType('P2PKH', script[3:23])
    if len(script) == 23 and script[:2] == b'\xa9\x14' and script[-1:] == b'\x87':
        return ScriptType('P2SH', script[2:22])
    # Requiring a decoded final opcode excludes truncated trailing pushes.
    ops = list(instructions(script))
    decoded_size = sum(1 + (0 if data is None else len(data)) +
                       ({76: 1, 77: 2, 78: 4}.get(op, 0)) for op, data in ops)
    if decoded_size != len(script):
        return ScriptType('unknown')
    if script.endswith(b'\xac') and len(ops) == 2 and ops[-1] == (172, None):
        key = ops[0][1]
        if key is not None and len(key) in (33, 65):
            return ScriptType('P2PK', keys=(key,))
    if script.endswith(b'\xae') and len(ops) >= 3 and ops[-1] == (174, None):
        m, n = _small_int(ops[0][0]), _small_int(ops[-2][0])
        keys = tuple(data for _, data in ops[1:-2])
        if (m is not None and n is not None and m <= n and n == len(keys)
                and all(k is not None and len(k) in (33, 65) for k in keys)):
            return ScriptType('multisig', keys=keys)
    return ScriptType('unknown')


def _compact_size(n):
    if n < 253:
        return bytes([n])
    for prefix, width in ((253, 2), (254, 4), (255, 8)):
        if n < 1 << (width * 8):
            return bytes([prefix]) + n.to_bytes(width, 'little')
    raise ValueError('CompactSize overflow')


def _tagged_hash(tag, data):
    tag_hash = hashlib.sha256(tag).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


@dataclass(frozen=True)
class RevealedLeaf:
    version: int
    script: bytes
    path: tuple = ()

    def __post_init__(self):
        if not 0 <= self.version <= 254 or self.version & 1:
            raise ValueError('invalid leaf version')
        path = tuple(self.path)
        if len(path) > 128:
            raise ValueError('Merkle path exceeds 128 hashes')
        if any(len(h) != 32 for h in path):
            raise ValueError('invalid Merkle path hash')
        object.__setattr__(self, 'path', path)


#: BIP 342 OP_SUCCESSx opcodes. A tapscript that decodes to one is valid unconditionally.
_OP_SUCCESS = frozenset([80, 98, 137, 138, 141, 142] + list(range(126, 130)) +
                        list(range(131, 135)) + list(range(149, 154)) +
                        list(range(187, 255)))


def _has_key_reference(script: bytes, key_hashes: set, *, leaf: bool = False) -> bool:
    """Static test: a qualifying key or key-hash push, then a signature opcode.

    For a leaf the caller also requires leaf version 0xc0.
    """
    sizes = (32,) if leaf else (33, 65)
    sigops = (0xAC, 0xAD, 0xBA) if leaf else (0xAC, 0xAD, 0xAE, 0xAF)
    ops = list(instructions(script))
    if leaf and any(op in _OP_SUCCESS for op, _ in ops):
        return False
    seen_key = False
    for op, data in ops:
        if seen_key and op in sigops:
            return True
        if data is not None:
            if (len(data) in sizes and key_x(data) is not None) or (
                len(data) == 20 and data in key_hashes
            ):
                seen_key = True
    return False


def leaf_hashes(leaf):
    """Return k_0 through k_m; sibling hashes are deliberately excluded."""
    h = _tagged_hash(b'TapLeaf', bytes([leaf.version]) +
                     _compact_size(len(leaf.script)) + leaf.script)
    result = [h]
    for sibling in leaf.path:
        h = _tagged_hash(b'TapBranch', min(h, sibling) + max(h, sibling))
        result.append(h)
    return tuple(result)


@dataclass(frozen=True)
class ChainEvidence:
    """Evidence from confirmed transactions up to one evaluated block.

    Match sets are snapshots computed once. Construct a new object to add evidence.
    The *_matches sets hold the commitments of revealed scripts and leaves that have
    a key reference; the *_revealed sets hold those of every revealed script and leaf.
    own_spend_count counts confirmed spends of the exact scriptPubKey.
    complete means all applicable chain tests were checked through that block.
    """
    published_keys: tuple = ()
    revealed_scripts: tuple = ()
    revealed_leaves: tuple = ()
    own_spend_count: Optional[int] = None
    complete: bool = False
    bip360_active: bool = False
    p2sh_matches: frozenset = field(init=False, repr=False)
    p2wsh_matches: frozenset = field(init=False, repr=False)
    p2mr_matches: frozenset = field(init=False, repr=False)
    p2sh_revealed: frozenset = field(init=False, repr=False)
    p2wsh_revealed: frozenset = field(init=False, repr=False)
    p2mr_revealed: frozenset = field(init=False, repr=False)
    key_hashes: frozenset = field(init=False, repr=False)
    wrapped_key_hashes: frozenset = field(init=False, repr=False)

    def __post_init__(self):
        # A truthy non-bool such as the string 'false' must not be read as True.
        if type(self.complete) is not bool or type(self.bip360_active) is not bool:
            raise TypeError('complete and bip360_active must be bool')
        if self.own_spend_count is not None:
            if type(self.own_spend_count) is not int:
                raise TypeError('own_spend_count must be an int or None')
            if self.own_spend_count < 0:
                raise ValueError('negative own-spend count')
        xs = {x for x in (key_x(k) for k in self.published_keys) if x is not None}
        scripts = frozenset(self.revealed_scripts)
        leaves = tuple(self.revealed_leaves)
        sh, wsh, mr, kh, wrapped = set(), set(), set(), set(), set()
        sh_all, wsh_all, mr_all = set(), set(), set()
        for script in scripts:
            xs.update(_revealed_script_key_xs(script))
        for leaf in leaves:
            xs.update(_revealed_script_key_xs(leaf.script, leaf=True))
        for x in xs:
            for encoding in key_encodings(x):
                digest = hash160(encoding)
                kh.add(digest)
                wrapped.add(hash160(b'\x00\x14' + digest))
        for script in scripts:
            digest = hashlib.sha256(script).digest()
            script_hashes = (hash160(script), hash160(b'\x00\x20' + digest))
            sh_all.update(script_hashes)
            wsh_all.add(digest)
            if _has_key_reference(script, kh):
                sh.update(script_hashes)
                wsh.add(digest)
        if leaves:
            xonly_hashes = {hash160(x) for x in xs}
            for leaf in leaves:
                hashes = leaf_hashes(leaf)
                mr_all.update(hashes)
                # Only leaf version 0xc0 has script rules this test can read.
                if leaf.version == 0xC0 and _has_key_reference(leaf.script, xonly_hashes,
                                                               leaf=True):
                    mr.update(hashes)
        for name, value in (('published_keys', frozenset(xs)), ('revealed_scripts', scripts),
                            ('revealed_leaves', leaves), ('p2sh_matches', frozenset(sh)),
                            ('p2wsh_matches', frozenset(wsh)), ('p2mr_matches', frozenset(mr)),
                            ('p2sh_revealed', frozenset(sh_all)),
                            ('p2wsh_revealed', frozenset(wsh_all)),
                            ('p2mr_revealed', frozenset(mr_all)),
                            ('key_hashes', frozenset(kh)),
                            ('wrapped_key_hashes', frozenset(wrapped))):
            object.__setattr__(self, name, value)


@dataclass(frozen=True)
class Classification:
    level: Level
    p2mr_pre_activation: bool


def classify(script: bytes, evidence: Optional[ChainEvidence] = None) -> Level:
    return classify_output(script, evidence).level


def classify_output(script: bytes, evidence: Optional[ChainEvidence] = None) -> Classification:
    """Return the level, and whether a 5220{32} output was evaluated without P2MR rules.

    The flag is a diagnostic of this implementation; such an output is UNDETERMINED.
    """
    evidence = evidence if evidence is not None else ChainEvidence()
    t = recognize(script, evidence.bip360_active)
    return Classification(_classify(t, evidence), t.p2mr_pre_activation)


def _classify(t: ScriptType, evidence: ChainEvidence) -> Level:
    if t.name in ('unclassified', 'unknown'):
        return Level.UNDETERMINED
    if t.name in ('P2PK', 'multisig', 'P2TR'):
        valid = any(key_x(k) is not None for k in t.keys)
        return Level.EXPOSED_AT_REST if valid else Level.UNDETERMINED
    if t.p2mr_pre_activation:
        # Without the P2MR consensus rules, 5220{32} is an unassigned witness program.
        return Level.UNDETERMINED
    script_matches = {'P2SH': evidence.p2sh_matches,
                      'P2WSH': evidence.p2wsh_matches, 'P2MR': evidence.p2mr_matches}
    if t.commitment in script_matches.get(t.name, ()):
        return Level.EXPOSED_AT_REST
    if t.name in ('P2PKH', 'P2WPKH') and t.commitment in evidence.key_hashes:
        return Level.EXPOSED_AT_REST
    if t.name == 'P2SH' and t.commitment in evidence.wrapped_key_hashes:
        return Level.EXPOSED_AT_REST
    if t.name in ('P2PKH', 'P2WPKH') and evidence.own_spend_count is not None and evidence.own_spend_count > 0:
        return Level.EXPOSED_AT_REST
    revealed = {'P2SH': evidence.p2sh_revealed,
                'P2WSH': evidence.p2wsh_revealed, 'P2MR': evidence.p2mr_revealed}
    if t.commitment in revealed.get(t.name, ()):
        # Matched only by a revealed script or leaf without a key reference.
        return Level.UNDETERMINED
    return Level.EXPOSED_ON_SPEND if evidence.complete else Level.UNDETERMINED


class _Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, size):
        if size > len(self.data) - self.pos:
            raise ValueError('truncated transaction')
        result = self.data[self.pos:self.pos + size]
        self.pos += size
        return result

    def count(self):
        first = self.take(1)[0]
        if first < 253:
            return first
        width = {253: 2, 254: 4, 255: 8}[first]
        value = int.from_bytes(self.take(width), 'little')
        if value < {253: 253, 254: 65536, 255: 4294967296}[first]:
            raise ValueError('non-canonical CompactSize')
        return value

    def vector(self):
        return self.take(self.count())


def _parse_transaction(tx):
    r = _Reader(tx)
    r.take(4)
    segwit = tx[4:5] == b'\x00'
    if segwit and r.take(2) != b'\x00\x01':
        raise ValueError('invalid witness marker or flags')
    inputs = []
    for _ in range(r.count()):
        prev = r.take(36)
        script = r.vector()
        r.take(4)
        inputs.append((prev == b'\x00' * 32 + b'\xff' * 4, script))
    outputs = []
    for _ in range(r.count()):
        r.take(8)
        outputs.append(r.vector())
    witnesses = [() for _ in inputs]
    if segwit:
        witnesses = [tuple(r.vector() for _ in range(r.count())) for _ in inputs]
        if not any(witnesses):
            raise ValueError('superfluous witness serialization')
    r.take(4)
    if r.pos != len(tx):
        raise ValueError('trailing transaction bytes')
    return inputs, outputs, witnesses


def _revealed_hash_scripts(spent, script_sig, witness):
    if spent.name == 'P2SH':
        for op, data in reversed(list(instructions(script_sig))):
            if data is None:
                if op == 79:  # OP_1NEGATE
                    data = b'\x81'
                else:
                    number = _small_int(op)
                    if number is None:
                        continue
                    data = bytes([number])
            if hash160(data) == spent.commitment:
                yield data
                spent = recognize(data)
                break
    if spent.name == 'P2WSH' and witness:
        script = witness[-1]
        if hashlib.sha256(script).digest() == spent.commitment:
            yield script


def extract_evidence(tx: bytes, prevout_scripts, bip360_active=False) -> ChainEvidence:
    """Extract partial evidence without executing scripts or validating the spend.

    prevout_scripts has one bytes entry per input; a coinbase entry may be None.
    The caller supplies only confirmed transactions. The prevout form determines
    where to find the revealed data. bip360_active is the evaluated block's state.
    Raises ValueError on malformed transaction serialization.
    """
    inputs, outputs, witnesses = _parse_transaction(tx)
    if len(prevout_scripts) != len(inputs):
        raise ValueError('one prevout script is required per input')
    keys, scripts, leaves = set(), set(), []

    def publish(data, include_xonly=False):
        x = _published_key_x(data, include_xonly)
        if x is not None:
            keys.add(x)

    for output in outputs:
        keys.update(_pushed_key_xs(output))
        if recognize(output).name == 'P2TR':
            publish(output[2:], True)
    for (coinbase, script_sig), witness, prevout in zip(inputs, witnesses, prevout_scripts):
        keys.update(_pushed_key_xs(script_sig))
        for element in witness:
            publish(element)
        if coinbase:
            continue
        if prevout is None:
            raise ValueError('prevout script missing for a non-coinbase input')
        spent = recognize(prevout)
        kind = spent.name
        if kind in ('P2SH', 'P2WSH'):
            scripts.update(_revealed_hash_scripts(spent, script_sig, witness))
        elif kind in ('P2TR', 'P2MR'):
            stack = witness
            if len(stack) >= 2 and stack[-1].startswith(b'\x50'):
                stack = stack[:-1]
            if len(stack) < 2:
                continue
            script, control = stack[-2:]
            base = 33 if kind == 'P2TR' else 1
            if len(control) < base or (len(control) - base) % 32:
                continue
            if (len(control) - base) // 32 > 128:
                continue
            if kind == 'P2MR' and not control[0] & 1:
                continue
            if kind == 'P2TR':
                publish(control[1:33], True)
            leaf = RevealedLeaf(control[0] & 254, script,
                                tuple(control[i:i + 32] for i in range(base, len(control), 32)))
            leaves.append(leaf)
            for element in stack[:-2]:
                if len(element) == 32:
                    publish(element, include_xonly=True)
    # ChainEvidence collects the keys published by these scripts and leaves.
    return ChainEvidence(tuple(keys), tuple(scripts), tuple(leaves),
                         bip360_active=bip360_active)


_SPEC_SCRIPTS = [('P2PK, uncompressed key (genesis coinbase output script)',
  '4104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac',
  'EXPOSED_AT_REST',
  False),
 ('P2PK, compressed key',
  '2102f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9ac',
  'EXPOSED_AT_REST',
  False),
 ('P2PKH', '76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac', 'EXPOSED_ON_SPEND', False),
 ('P2MS, 1-of-2 bare multisig',
  '51210222222222222222222222222222222222222222222222222222222222222222222103333333333333333333333333333333333333333333333333333333333333333352ae',
  'EXPOSED_AT_REST',
  False),
 ('P2SH', 'a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba87', 'EXPOSED_ON_SPEND', False),
 ('P2WPKH (witness v0, 20-byte program)',
  '001489abcdefabbaabbaabbaabbaabbaabbaabbaabba',
  'EXPOSED_ON_SPEND',
  False),
 ('P2WSH (witness v0, 32-byte program)',
  '00201111111111111111111111111111111111111111111111111111111111111111',
  'EXPOSED_ON_SPEND',
  False),
 ("P2TR (witness v1, 32-byte program; output key is the generator's x-coordinate)",
  '512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798',
  'EXPOSED_AT_REST',
  False),
 ('Witness version 1, 32-byte program that is not a valid x-coordinate',
  '5120ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  'UNDETERMINED',
  False),
 ('P2MR (witness v2, 32-byte program, BIP 360)',
  '52201111111111111111111111111111111111111111111111111111111111111111',
  'EXPOSED_ON_SPEND',
  True),
 ('Witness v2, 32-byte program where the P2MR consensus rules are not enforced',
  '52201111111111111111111111111111111111111111111111111111111111111111',
  'UNDETERMINED',
  False),
 ('Witness version 1, 2-byte program (pay-to-anchor)', '51024e73', 'UNDETERMINED', False),
 ('Witness v2, 16-byte program - valid per BIP 350, semantics unassigned',
  '5210751e76e8199196d454941c45d1b3a323',
  'UNDETERMINED',
  False),
 ('Witness v16, 40-byte program - valid per BIP 350, semantics unassigned',
  '60285fbf4c95ba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1cba1c',
  'UNDETERMINED',
  False)]

_G = bytes.fromhex('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798')
_G2 = bytes.fromhex('c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5')
#: Prefix of the SHA-256 preimages from which fixture keys and Merkle path hashes are derived.
_FIXTURE_TAG = b'BIP 362 test vector '


def _fixture_x(label, first_byte=None):
    """Derive a valid x-coordinate from a label; first_byte, if given, becomes its first byte."""
    x = int.from_bytes(hashlib.sha256(_FIXTURE_TAG + label).digest(), 'big') % _P
    if first_byte is not None:
        x = (first_byte << 248) | (x & ((1 << 248) - 1))
    while _lift_x(x) is None:
        x += 1
    return x.to_bytes(32, 'big')


def _push(data):
    if len(data) <= 75:
        return bytes([len(data)]) + data
    if len(data) <= 255:
        return b'\x4c' + bytes([len(data)]) + data
    return b'\x4d' + len(data).to_bytes(2, 'little') + data


def _pushdata(width, data):
    """Push data with the OP_PUSHDATA opcode whose length field is 1, 2 or 4 bytes wide."""
    opcode = {1: b'\x4c', 2: b'\x4d', 4: b'\x4e'}[width]
    return opcode + len(data).to_bytes(width, 'little') + data


def _p2pkh(key):
    return b'\x76\xa9\x14' + hash160(key) + b'\x88\xac'


def _p2wpkh(key):
    return b'\x00\x14' + hash160(key)


def _p2sh(script):
    return b'\xa9\x14' + hash160(script) + b'\x87'


def _p2wsh(script):
    return b'\x00\x20' + hashlib.sha256(script).digest()


def _evidence_json(keys=(), scripts=(), leaves=(), count=0, complete=True, active=False):
    return {'published_keys': [k.hex() for k in keys],
            'revealed_scripts': [s.hex() for s in scripts],
            'revealed_leaves': [{'version': leaf.version, 'script': leaf.script.hex(),
                                 'path': [h.hex() for h in leaf.path]} for leaf in leaves],
            'own_spend_count': count, 'complete': complete, 'bip360_active': active}


def _load_evidence(data):
    return ChainEvidence(
        tuple(bytes.fromhex(k) for k in data['published_keys']),
        tuple(bytes.fromhex(s) for s in data['revealed_scripts']),
        tuple(RevealedLeaf(leaf['version'], bytes.fromhex(leaf['script']),
                           tuple(bytes.fromhex(h) for h in leaf['path']))
              for leaf in data['revealed_leaves']),
        data['own_spend_count'], data['complete'], data['bip360_active'])


def _fixture(label, description, script, expected, **kwargs):
    return {'id': label, 'description': description, 'script_pubkey': script.hex(),
            'evidence': _evidence_json(**kwargs), 'expected': expected}


def _serialize_tx(inputs, outputs):
    """Build fixture transactions from (coinbase, scriptSig, witness) inputs."""
    segwit = any(witness for _, _, witness in inputs)
    tx = b'\x02\x00\x00\x00' + (b'\x00\x01' if segwit else b'')
    tx += _compact_size(len(inputs))
    for coinbase, script, _ in inputs:
        tx += (b'\x00' * 32 + b'\xff' * 4 if coinbase else b'\x11' * 32 + b'\x00' * 4)
        tx += _compact_size(len(script)) + script + b'\xff' * 4
    tx += _compact_size(len(outputs))
    for script in outputs:
        tx += b'\x00' * 8 + _compact_size(len(script)) + script
    if segwit:
        for _, _, witness in inputs:
            tx += _compact_size(len(witness))
            for element in witness:
                tx += _compact_size(len(element)) + element
    return tx + b'\x00' * 4


def build_vectors():
    """Generate deterministic fixtures, including all hashes and transactions."""
    rest, spend, unknown = 'EXPOSED_AT_REST', 'EXPOSED_ON_SPEND', 'UNDETERMINED'
    k, k2 = b'\x02' + _G, b'\x02' + _G2
    multisig = b'\x52' + _push(k) + _push(k2) + b'\x52\xae'
    no_sig = b'\x51'
    leaf_script = _push(_G2) + b'\xac'
    leaf = RevealedLeaf(192, leaf_script, (hashlib.sha256(b'sibling').digest(),))
    root = leaf_hashes(leaf)[-1]
    scripts = [_fixture('S%02d' % i, desc, bytes.fromhex(raw), expected, active=active)
               for i, (desc, raw, expected, active) in enumerate(_SPEC_SCRIPTS, 1)]
    document_scripts = scripts[:8] + [scripts[9], *scripts[12:], scripts[10]]
    for row, vector in enumerate(document_scripts, 1):
        vector['bip'] = 'script-%02d' % row
    scripts[9]['expected_p2mr_pre_activation'] = False
    scripts[10]['expected_p2mr_pre_activation'] = True
    history = [
        _fixture('H01', 'P2PKH script, one or more confirmed spends, balance remains',
                 _p2pkh(k), rest, keys=(k,), count=1),
        _fixture('H02', 'P2PKH key in P2PK output', _p2pkh(k), rest, keys=(k,)),
        _fixture('H03', 'P2WPKH x-coordinate in P2TR output', _p2wpkh(k), rest, keys=(_G,)),
        _fixture('H04', 'P2SH-P2WPKH key published by P2WPKH spend', _p2sh(_p2wpkh(k)), rest, keys=(k,)),
        _fixture('H05', 'P2WSH script revealed through P2SH-P2WSH', _p2wsh(multisig), rest,
                 keys=(k, k2), scripts=(_p2wsh(multisig), multisig)),
        _fixture('H06', 'P2WSH script, a confirmed spend revealed its witness script, '
                 'which has no key reference',
                 _p2wsh(no_sig), unknown, scripts=(no_sig,), count=None),
        _fixture('H07', 'P2WSH 2-of-2 keys published but script hidden', _p2wsh(multisig), spend, keys=(k, k2)),
        _fixture('H08', 'P2PKH script, no confirmed spend, derived condition checked and not met',
                 _p2pkh(k), spend),
        _fixture('H09', 'P2PKH script, no confirmed spend, retrieved history truncated',
                 _p2pkh(k), unknown, complete=False),
        _fixture('H10', 'P2PKH positive count without retrieved spends', _p2pkh(k), rest, count=1, complete=False),
        _fixture('H11', 'P2MR script, no confirmed spend, a confirmed P2TR script-path spend '
                 'that the implementation examined revealed a leaf and path giving its root',
                 b'\x52\x20' + root, rest, keys=(_G2,), leaves=(leaf,), active=True),
        _fixture('H12', 'P2MR script, no confirmed spend, a key in one of its leaves is a '
                 'published key, derived condition checked and not met',
                 b'\x52\x20' + root, spend, keys=(k2,), active=True),
        _fixture('H13', 'P2TR script, no confirmed spend', b'\x51\x20' + _G, rest),
        _fixture('H14', 'P2PKH script, no confirmed spend, its key was published in a leaf '
                 'revealed by a confirmed P2MR spend',
                 _p2pkh(k2), rest, keys=(_G2,), leaves=(leaf,), active=True),
        _fixture('H15', 'P2WSH script, one or more confirmed spends revealing the witness '
                 'script, balance remains',
                 _p2wsh(multisig), rest, count=1, keys=(k, k2), scripts=(multisig,)),
        _fixture('H16', 'P2MR script, no confirmed spend, derived condition checked and not met',
                 b'\x52\x20' + root, spend, active=True),
        _fixture('H17', 'P2MR script, a confirmed spend revealed a leaf and Merkle path giving its root',
                 b'\x52\x20' + root, rest, keys=(_G2,), leaves=(leaf,), count=None, active=True),
        _fixture('H18', 'P2SH script, spend count unavailable, history incomplete',
                 _p2sh(multisig), unknown, count=None, complete=False),
        _fixture('H19', 'P2MR script, positive spend count, spends not examined',
                 b'\x52\x20' + root, unknown, count=1, complete=False, active=True),
        _fixture('H20', 'P2PKH script, zero spend count from an address-indexed source, '
                 'its key published in a transaction the implementation examined',
                 _p2pkh(k), rest, keys=(k,), complete=False),
        _fixture('H21', 'P2WSH script, positive spend count, spends not examined',
                 _p2wsh(multisig), unknown, count=1, complete=False),
    ]
    history_ids = {1: 'H01', 2: 'H15', 3: 'H09', 4: 'H08', 5: 'H13', 6: 'H16',
                   9: 'H12', 11: 'H18', 12: 'H19', 13: 'H20', 14: 'H06', 15: 'H21'}
    history_by_id = {vector['id']: vector for vector in history}
    for row, vector_id in history_ids.items():
        history_by_id[vector_id]['bip'] = 'history-%02d' % row
    history[4]['classifications'] = [{'script_pubkey': _p2wpkh(k).hex(), 'expected': rest}]
    edges = []

    def edge(desc, script, expected, **kwargs):
        edges.append(_fixture('C%02d' % (len(edges) + 1), desc, script, expected, **kwargs))

    for encoding in key_encodings(_G):
        for target in (_p2pkh(encoding), _p2wpkh(encoding), _p2sh(_p2wpkh(encoding))):
            edge('Six-encoding expansion from x-only key', target, rest, keys=(_G,))
        edge('Accept each published encoding', _p2pkh(k), rest, keys=(encoding,))
    bad = b'\x02' + b'\xff' * 32
    for invalid in (bad, b'\x04' + _G + b'\x00' * 32,
                    b'\x07' + key_encodings(_G)[4][1:], b'\x05' + _G):
        edge('Invalid P2PK key', _push(invalid) + b'\xac', unknown)
        edge('Ignore invalid published key', _p2pkh(k), spend, keys=(invalid,))
    edge('Invalid P2TR x-coordinate', b'\x51\x20' + b'\xff' * 32, unknown)
    edge('Multisig 2-of-2 with one valid key', b'\x52' + _push(k) + _push(bad) + b'\x52\xae', rest)
    edge('Multisig one valid key suffices', b'\x51' + _push(k) + _push(bad) + b'\x52\xae', rest)
    edge('Multisig repeats the same key', b'\x52' + _push(k) * 2 + b'\x52\xae', rest)
    edge('Multisig m zero with invalid key', b'\x00' + _push(bad) + b'\x51\xae', unknown)
    edge('Multisig zero of zero', b'\x00\x00\xae', unknown)
    edge('Multisig mismatched n', b'\x51' + _push(k) + b'\x52\xae', unknown)
    edge('Multisig m greater than n', b'\x52' + _push(k) + b'\x51\xae', unknown)
    edge('Truncated suffix after P2PK', _push(k) + b'\xac\x4c\xff\xac', unknown)
    edge('Non-minimal P2PK push', b'\x4c\x21' + k + b'\xac', rest)
    edge('Non-minimal multisig push', b'\x51\x4d\x21\x00' + k + b'\x51\xae', rest)
    edge('P2A', b'\x51\x02\x4e\x73', unknown)
    edge('OP_RETURN', b'\x6a' + _push(k), unknown)
    edge('Wrong-length witness v0', b'\x00\x02\x11\x22', unknown)
    edge('Non-direct witness program push', b'\x00\x4c\x14' + b'\x11' * 20, unknown)
    edge('Trailing witness byte', _p2wpkh(k) + b'\x00', unknown)
    for target in (_p2pkh(k), _p2wpkh(k), _p2sh(multisig), _p2wsh(multisig), b'\x52\x20' + root):
        count_level = rest if target in (_p2pkh(k), _p2wpkh(k)) else unknown
        edge('Positive own-spend count with partial evidence', target, count_level,
             count=1, complete=False, active=True)
        edge('Zero count insufficient with partial evidence', target, unknown, complete=False, active=True)
        edge('Complete history, no spend count given', target, spend, count=None, active=True)
    edge('Pre-activation P2MR positive count with complete evidence', b'\x52\x20' + root, unknown, count=1)
    edge('P2SH direct revealed script', _p2sh(multisig), rest, keys=(k, k2), scripts=(multisig,))
    edge('P2SH nested P2WSH commitment', _p2sh(_p2wsh(multisig)), rest, keys=(k, k2), scripts=(multisig,))
    edge('Leaf bytes alone do not open P2SH', _p2sh(leaf.script), spend, keys=(_G2,), leaves=(leaf,))
    edge('Leaf bytes alone do not open P2SH-P2WSH', _p2sh(_p2wsh(leaf.script)), spend,
         keys=(_G2,), leaves=(leaf,))
    edge('Leaf bytes alone do not open P2WSH', _p2wsh(leaf.script), spend, keys=(_G2,), leaves=(leaf,))
    edge('Partial key evidence establishes exposure', _p2pkh(k), rest, keys=(k,), complete=False)
    edge('Partial script evidence establishes exposure', _p2wsh(multisig), rest, scripts=(multisig,), complete=False)
    edge('Revealed leaf does not classify a P2MR-form output before activation',
         b'\x52\x20' + root, unknown, leaves=(leaf,), count=0)
    edge('Revealed P2MR leaf publishes its x-only key', _p2pkh(k2), rest, leaves=(leaf,), active=True)
    edge('Revealed 2-of-2 witness script publishes its keys', _p2pkh(k), rest, scripts=(multisig,))
    key_script = bytes.fromhex('02000075' + '61' * 28 + '51')
    edge('Revealed witness script is itself a public key', _p2pkh(key_script), rest,
         scripts=(key_script,))
    edge('P2PK key pushed by OP_PUSHDATA2', b'\x4d\x21\x00' + k + b'\xac', rest)
    edge('P2PK key pushed by OP_PUSHDATA4', b'\x4e\x21\x00\x00\x00' + k + b'\xac', rest)
    edge('Multisig key pushed by OP_PUSHDATA4', b'\x51\x4e\x21\x00\x00\x00' + k + b'\x51\xae', rest)
    edge('Multisig sixteen keys', b'\x51' + _push(k) * 16 + b'\x60\xae', rest)
    edge('Multisig 16-of-16, largest key count the P2MS template matches',
         b'\x60' + _push(k) * 16 + b'\x60\xae', rest)
    edge('Keyless nested P2SH-P2WSH script with positive count', _p2sh(_p2wsh(no_sig)), unknown,
         scripts=(no_sig,), count=1)
    edge('Keyless direct P2SH script with positive count', _p2sh(no_sig), unknown,
         scripts=(no_sig,), count=1)
    edge('Keyless P2WSH script with positive count', _p2wsh(no_sig), unknown,
         scripts=(no_sig,), count=1)
    edge('P2SH positive count with complete history and no revealed script',
         _p2sh(multisig), spend, count=1, active=True)
    edge('SEC-encoded raw witness script has no key reference as a script',
         _p2wsh(key_script), unknown, scripts=(key_script,))
    edge('Key push without signature opcode has no key reference',
         _p2sh(_push(k)), unknown, scripts=(_push(k),))
    edge('Published key hash before signature opcode in witness script',
         _p2wsh(_p2pkh(k)), rest, scripts=(_p2pkh(k),), keys=(k,), complete=False)
    edge('Miniscript-form key-hash check with timelock suffix',
         _p2wsh(b'\x76\xa9' + _push(hash160(k)) + b'\x88\xad\x51\xb2'), rest,
         scripts=(b'\x76\xa9' + _push(hash160(k)) + b'\x88\xad\x51\xb2',), keys=(k,), complete=False)
    edge('Unmatched key hash before signature opcode in witness script',
         _p2wsh(_p2pkh(k)), unknown, scripts=(_p2pkh(k),), keys=(k2,))
    for desc, raw, level in (
            ('Tapscript hashlock with valid-x operand has no signature opcode',
             b'\xa8' + _push(_G2) + b'\x87', unknown),
            ('Tapscript bare OP_CHECKSIG leaf commits to no key', b'\xac', unknown),
            ('Tapscript published x-only key hash before signature opcode',
             b'\x76\xa9' + _push(hash160(_G2)) + b'\x88\xac', rest),
            ('Tapscript key push after OP_SUCCESS followed by OP_CHECKSIG',
             b'\x50' + _push(_G2) + b'\xac', unknown)):
        item = RevealedLeaf(192, raw)
        edge(desc, b'\x52\x20' + leaf_hashes(item)[0], level,
             leaves=(item,), keys=(_G2,), active=True)
    # Key reference test: push kinds and signature opcodes not covered above.
    uncompressed = key_encodings(_G)[2]
    cmsv = b'\x51' + _push(uncompressed) + b'\x51\xaf\x51'
    edge('Uncompressed key push before OP_CHECKMULTISIGVERIFY in witness script',
         _p2wsh(cmsv), rest, scripts=(cmsv,), complete=False)
    edge('Hash of the uncompressed encoding of a published x-coordinate before OP_CHECKSIG',
         _p2wsh(_p2pkh(uncompressed)), rest, scripts=(_p2pkh(uncompressed),), keys=(_G,),
         complete=False)
    decoy = (_push(bad) + _push(_G) + _push(hash160(_G2)) + b'\xac' +
             _push(k) + b'\xba\x01\xac')
    edge('Witness script with only non-qualifying pushes before OP_CHECKSIG and no '
         'qualifying signature opcode after its key push',
         _p2wsh(decoy), unknown, scripts=(decoy,), keys=(_G2,))
    decoy_leaf = RevealedLeaf(192, _push(b'\xff' * 32) + _push(k2) + _push(hash160(k2)) +
                              b'\xac' + _push(_G2) + b'\xae\xaf\x01\xac')
    edge('Leaf with only non-qualifying pushes before OP_CHECKSIG and no qualifying '
         'signature opcode after its key push',
         b'\x52\x20' + leaf_hashes(decoy_leaf)[0], unknown, leaves=(decoy_leaf,), active=True)
    for desc, raw, level in (
            ('Tapscript key push before OP_CHECKSIGVERIFY', _push(_G2) + b'\xad\x51', rest),
            ('Tapscript key push before OP_CHECKSIGADD',
             b'\x00' + _push(_G2) + b'\xba\x51\x9c', rest),
            ('Tapscript OP_SUCCESS after the signature opcode',
             _push(_G2) + b'\xac\x50', unknown)):
        item = RevealedLeaf(192, raw)
        edge(desc, b'\x52\x20' + leaf_hashes(item)[0], level, leaves=(item,), active=True)
    other_version = RevealedLeaf(194, leaf_script)
    edge('Leaf version other than 0xc0 has no key reference',
         b'\x52\x20' + leaf_hashes(other_version)[0], unknown,
         leaves=(other_version,), active=True)
    # The same bytes qualify as a script and as a leaf; neither opens the other's commitment.
    dual = _push(k) + _push(_G2) + b'\xac'
    dual_leaf = RevealedLeaf(192, dual)
    edge('Revealed leaf does not open P2WSH with the same bytes', _p2wsh(dual), spend,
         leaves=(dual_leaf,), active=True)
    edge('Revealed leaf does not open P2SH with the same bytes', _p2sh(dual), spend,
         leaves=(dual_leaf,), active=True)
    edge('Revealed leaf does not open P2SH-P2WSH with the same bytes', _p2sh(_p2wsh(dual)), spend,
         leaves=(dual_leaf,), active=True)
    edge('Revealed script does not open P2MR with the same bytes',
         b'\x52\x20' + leaf_hashes(dual_leaf)[0], spend, scripts=(dual,), active=True)
    # Template boundaries of bare multisig, and structural types under partial history.
    edge('Multisig m zero with valid key', b'\x00' + _push(k) + b'\x51\xae', rest)
    edge('Multisig one valid key beside a 33-byte push with an invalid prefix',
         b'\x51' + _push(k) + _push(b'\x05' + _G) + b'\x52\xae', rest)
    edge('Multisig with seventeen keys matches no template',
         b'\x51' + _push(k) * 17 + b'\x01\x11\xae', unknown)
    edge('P2PK with incomplete history', _push(k) + b'\xac', rest, count=None, complete=False)
    edge('Bare multisig with incomplete history', b'\x51' + _push(k) + b'\x51\xae', rest,
         count=None, complete=False)
    # A key published by one revealed item completes a key-hash reference in another.
    hybrid = key_encodings(_G)[4]
    edge('Key published by a revealed leaf completes a key-hash reference in a witness script',
         _p2wsh(_p2pkh(hybrid)), rest, scripts=(_p2pkh(hybrid),),
         leaves=(RevealedLeaf(194, _push(_G) + b'\xac'),), active=True)
    # Two leaves under one root: a key reference in either is enough; path hashes never match.
    sibling = leaf.path[0]
    keyed_k0 = leaf_hashes(RevealedLeaf(192, leaf_script))[0]
    inner = leaf_hashes(RevealedLeaf(192, no_sig, (sibling,)))[1]
    shared = dict(leaves=(RevealedLeaf(192, no_sig, (sibling, keyed_k0)),
                          RevealedLeaf(192, leaf_script, (inner,))), active=True)
    for desc, node, level in (
            ('Root shared by a leaf without and a leaf with a key reference',
             leaf_hashes(shared['leaves'][1])[-1], rest),
            ('Inner Merkle hash reached only through the leaf without a key reference',
             inner, unknown),
            ('Leaf hash of the leaf with a key reference, also a path hash of the other leaf',
             keyed_k0, rest),
            ('Path hash that is not a Merkle hash of any revealed leaf', sibling, spend)):
        edge(desc, b'\x52\x20' + node, level, **shared)
    # The key reference test uses the instructions decoded before an incomplete push.
    truncated = b'\x50' + _push(k) + b'\x61\xac\x4d\x01'
    edge('Key reference in the instructions decoded before an incomplete push',
         _p2wsh(truncated), rest, scripts=(truncated,))
    branches = b'\x63' + _push(k) + b'\x67\xac\x68'
    edge('Key push and signature opcode on different branches',
         _p2wsh(branches), rest, scripts=(branches,))
    truncated_leaf = RevealedLeaf(192, b'\x4c' + _push(_G2) + b'\x61\xac\x4d\x01')
    edge('Leaf key pushed by OP_PUSHDATA1, signature opcode before an incomplete push',
         b'\x52\x20' + leaf_hashes(truncated_leaf)[0], rest, leaves=(truncated_leaf,), active=True)
    # The OP_SUCCESSx range ends at 254, and pushed data is not an opcode.
    for desc, raw, level in (
            ('Tapscript opcode 254 is an OP_SUCCESS', leaf_script + b'\xfe', unknown),
            ('Tapscript opcode 255 is not an OP_SUCCESS', leaf_script + b'\xff', rest),
            ('Pushed byte 0x50 is data, not an OP_SUCCESS', b'\x01\x50' + leaf_script, rest)):
        item = RevealedLeaf(192, raw)
        edge(desc, b'\x52\x20' + leaf_hashes(item)[0], level, leaves=(item,), active=True)
    # Templates: which bytes and pushes they accept.
    off_curve = b'\x00' * 31 + b'\x05'
    edge('Multisig with a valid hybrid key after a key that is not on the curve',
         b'\x51' + _push(b'\x02' + off_curve) + _push(hybrid) + b'\x52\xae', rest)
    edge('Multisig whose only key is not on the curve',
         b'\x51' + _push(b'\x02' + off_curve) + b'\x51\xae', unknown)
    edge('Witness v1 program in range that is not an x-coordinate',
         b'\x51\x20' + off_curve, unknown)
    edge('Multisig with a 32-byte push', b'\x51' + _push(k) + _push(_G2) + b'\x52\xae', unknown)
    edge('Multisig with m as a data push', b'\x01\x01' + _push(k) + b'\x51\xae', unknown)
    edge('Witness v1 program pushed by OP_PUSHDATA1', b'\x51\x4c\x20' + _G, unknown)
    edge('Witness v2 program pushed by OP_PUSHDATA1', b'\x52\x4c\x20' + _G, unknown, active=True)
    edge('P2SH form with the hash pushed by OP_PUSHDATA1',
         b'\xa9\x4c\x14' + b'\x00' * 20 + b'\x87', unknown)
    edge('P2PKH form with the hash pushed by OP_PUSHDATA1',
         b'\x76\xa9\x4c\x14' + b'\x00' * 20 + b'\x88\xac', unknown)
    # A published key alone does not rebuild an unrevealed script, and x-only bytes are not hashed.
    single = _push(k) + b'\xac'
    for desc, target in (
            ('Single-key redeem script is not rebuilt from a published key', _p2sh(single)),
            ('Single-key witness script is not rebuilt from a published key', _p2wsh(single)),
            ('Single-key leaf is not rebuilt from a published key',
             b'\x52\x20' + leaf_hashes(RevealedLeaf(192, _push(_G) + b'\xac'))[0]),
            ('P2WPKH for the hash of the 32-byte x-coordinate', b'\x00\x14' + hash160(_G)),
            ('P2PKH for the hash of the 32-byte x-coordinate', _p2pkh(_G))):
        edge(desc, target, spend, keys=(_G,), active=True)
    # A 252-byte leaf is the longest whose length takes one CompactSize byte.
    one_byte = RevealedLeaf(192, leaf_script + b'\x61' * 218)
    edge('252-byte leaf uses a one-byte CompactSize', b'\x52\x20' + leaf_hashes(one_byte)[0],
         rest, leaves=(one_byte,), active=True)

    # One vector for several outputs judged on the same evidence, as in H05.
    def edge_targets(desc, targets, **kwargs):
        edge(desc, *targets[0], **kwargs)
        edges[-1]['classifications'] = [{'script_pubkey': s.hex(), 'expected': e}
                                        for s, e in targets[1:]]

    # Keys that no vector above uses, and the hash and the program of the script vectors.
    xa, xb, xc, xd = (_fixture_x(label) for label in (b'A', b'B', b'C', b'D'))
    ka, kb, kc, kd = (b'\x02' + x for x in (xa, xb, xc, xd))
    h20, h32 = bytes.fromhex('89abcdefabbaabbaabbaabbaabbaabbaabbaabba'), b'\x11' * 32
    # Key validation. (1, y) and (x, 1) are curve points; p + 1 fits in 32 bytes and is 1 modulo p.
    p_plus_1 = (_P + 1).to_bytes(32, 'big')
    y_at_x1 = _lift_x(1).to_bytes(32, 'big')
    x_at_y1 = bytes.fromhex('1fe1e5ef3fceb5c135ab7741333ce5a6e80d68167653f6b2b24bcbcfaaaff507')
    edge_targets('Coordinates must be below p: x + p and y + p are not valid encodings',
                 [(_push(b'\x04' + p_plus_1 + y_at_x1) + b'\xac', unknown),
                  (_push(b'\x04' + x_at_y1 + p_plus_1) + b'\xac', unknown),
                  (_push(b'\x04' + x_at_y1 + b'\x00' * 31 + b'\x01') + b'\xac', rest),
                  (_push(b'\x02' + p_plus_1) + b'\xac', unknown),
                  (b'\x51\x20' + p_plus_1, unknown)])
    y_even, y_odd = uncompressed[33:], key_encodings(_G)[3][33:]
    edge_targets('Prefix bytes: 33 bytes need 0x02 or 0x03, 65 bytes need 0x04, 0x06 or 0x07',
                 [(_push(key) + b'\xac', unknown) for key in (
                     b'\x04' + _G, b'\x00' + _G, b'\x01' + _G, b'\x06' + _G, b'\x07' + _G,
                     b'\x02' + _G + y_even, b'\x03' + _G + y_odd, b'\x05' + _G + y_even,
                     b'\x00' + _G + y_even, b'\x08' + _G + y_even)])
    edge_targets('Hybrid encodings: 0x06 needs an even y and 0x07 an odd y, in both directions',
                 [(_push(prefix + _G + y) + b'\xac', level) for prefix, y, level in (
                     (b'\x06', y_odd, unknown), (b'\x07', y_even, unknown),
                     (b'\x06', y_even, rest), (b'\x07', y_odd, rest))])
    g3 = bytes.fromhex('f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9')
    e3 = key_encodings(g3)
    edge_targets('Six-encoding expansion for an x-coordinate whose computed square root '
                 '(x^3 + 7)^((p + 1) / 4) is odd',
                 [(script, rest) for script in (
                     _p2pkh(e3[4]), _p2pkh(e3[5]), _p2wpkh(e3[4]), _p2sh(_p2wpkh(e3[5])),
                     _p2pkh(e3[2]), _p2pkh(e3[3]), _p2pkh(e3[0]), _p2pkh(e3[1]))], keys=(g3,))
    edge('published_keys entries of a wrong length are not keys', _p2pkh(e3[0]), spend,
         keys=(b'\x04' + g3 + b'\x00' + e3[2][33:], g3 + e3[2][33:], e3[0] + b'\x00', g3[:31],
               b'\x00' + g3 + b'\x00'))
    # Templates: near misses of each of the eight, and P2MS forms that match.
    edge_targets('Near misses of the P2PK template',
                 [(script, unknown) for script in (
                     _push(_G) + b'\xac',
                     _push(k) + b'\xac\x61',
                     _push(k) + b'\xac\xac',
                     b'\x04\x00\xe1\xf5\x05\xb1\x75' + _push(k) + b'\xac',
                     _push(k) + b'\xad',
                     _push(uncompressed) + b'\xad',
                     b'\x51\xac',
                     _push(k) + b'\x01\xac')])
    edge_targets('Near misses of the P2MS template',
                 [(script, unknown) for script in (
                     b'\x51' + _push(ka) + _push(kb) + b'\x51\xae',
                     b'\x51' + _push(_G) + b'\x51\xae',
                     b'\x51' + _push(ka) + b'\x51\xaf',
                     b'\x51' + _push(ka) + b'\x51\xae\x61',
                     b'\x01\x01' + _push(ka) + b'\x51\xae',
                     b'\x51' + _push(ka) + b'\x01\x01\xae',
                     b'\x51' + _push(ka) * 17 + b'\x61\xae',
                     b'\x50' + _push(ka) + b'\x51\xae',
                     b'\x4f' + _push(ka) + b'\x51\xae',
                     b'\x52' + _push(ka) + _push(h20) + b'\x52\xae',
                     b'\x51\x61\x51\xae',
                     b'\x51' + _push(ka) + b'\x51\x01\xae',
                     b'\xae')])
    edge_targets('P2MS forms that match: OP_PUSHDATA1, 65-byte keys, and a valid key that is not '
                 'the first push',
                 [(script, rest) for script in (
                     b'\x51' + _pushdata(1, ka) + b'\x51\xae',
                     b'\x51' + _push(uncompressed) + b'\x51\xae',
                     b'\x51' + _push(hybrid) + b'\x51\xae',
                     b'\x51' + _push(bad) + _push(ka) + b'\x52\xae',
                     b'\x52' + _pushdata(1, uncompressed) + _pushdata(2, ka) + b'\x52\xae')])
    edge_targets('Near misses of the P2PKH template 76a914{20}88ac',
                 [(script, unknown) for script in (
                     b'\x76\xa9' + _pushdata(1, h20) + b'\x88\xac',
                     b'\x76\xa9' + _pushdata(2, h20) + b'\x88\xac',
                     b'\x76\xa9' + _pushdata(4, h20) + b'\x88\xac',
                     b'\x76\xa9\x14' + h20 + b'\x88\xac\x61',
                     b'\x76\xa9\x14' + h20 + b'\x61\x88\xac',
                     b'\x76\xa9\x14' + h20[:19] + b'\x88\xac',
                     b'\x77\xa9\x14' + h20 + b'\x88\xac',
                     b'\x76\xaa\x14' + h20 + b'\x88\xac',
                     b'\x76\xa9\x13' + h20 + b'\x88\xac',
                     b'\x76\xa9\x14' + h20 + b'\x87\xac',
                     b'\x76\xa9\x14' + h20 + b'\x88\xad')])
    edge_targets('Near misses of the P2SH template a914{20}87',
                 [(script, unknown) for script in (
                     b'\xa9' + _pushdata(1, h20) + b'\x87',
                     b'\xa9' + _pushdata(2, h20) + b'\x87',
                     b'\xa9' + _pushdata(4, h20) + b'\x87',
                     b'\xa9\x14' + h20 + b'\x87\x61',
                     b'\xa9\x14' + h20 + b'\x61\x87',
                     b'\xa9\x14' + h20[:19] + b'\x87',
                     b'\xaa\x14' + h20 + b'\x87',
                     b'\xa9\x13' + h20 + b'\x87',
                     b'\xa9\x14' + h20 + b'\x88')])
    edge_targets('Near misses of the P2WPKH and P2WSH templates',
                 [(script, unknown) for script in (
                     b'\x00' + _pushdata(2, h20),
                     b'\x00' + _pushdata(4, h20),
                     b'\x50\x14' + h20,
                     b'\x51\x14' + h20,
                     b'\x60\x14' + h20,
                     b'\x00' + _pushdata(1, h32),
                     b'\x00' + _pushdata(2, h32),
                     b'\x00' + _pushdata(4, h32),
                     b'\x00\x20' + h32 + b'\x00',
                     b'\x50\x20' + h32,
                     b'\x00\x21' + h32 + b'\x00',
                     b'\x00\x1f' + h32[:31])])
    edge_targets('Near misses of the P2TR template 5120{32}, including wrong program lengths',
                 [(script, unknown) for script in (
                     b'\x51' + _pushdata(1, _G),
                     b'\x51' + _pushdata(2, _G),
                     b'\x51' + _pushdata(4, _G),
                     b'\x51\x20' + _G + b'\x00',
                     b'\x51\x21' + k,
                     b'\x51\x1f' + _G[:31],
                     b'\x50\x20' + _G,
                     b'\x53\x20' + _G)])
    edge_targets('Near misses of the P2MR template 5220{32}, with the P2MR consensus rules enforced',
                 [(script, unknown) for script in (
                     b'\x52' + _pushdata(1, h32),
                     b'\x52' + _pushdata(2, h32),
                     b'\x52' + _pushdata(4, h32),
                     b'\x52\x20' + h32 + b'\x00',
                     b'\x52\x10' + h32[:16],
                     b'\x52\x21' + h32 + b'\x00',
                     b'\x53\x20' + h32,
                     b'\x60\x20' + h32)], active=True)
    # Key reference test: qualifying pushes, and keys published only by another revealed item.
    ea = key_encodings(xa)
    sec_leaf = RevealedLeaf(192, _push(ea[2]) + b'\xac')
    edge_targets('A 65-byte SEC key push in a leaf is published but is not a qualifying push of the leaf',
                 [(b'\x52\x20' + leaf_hashes(sec_leaf)[0], unknown), (_p2pkh(ea[2]), rest)],
                 leaves=(sec_leaf,), active=True)
    pushdata_scripts = (_pushdata(1, ka) + b'\xac', _pushdata(2, kb) + b'\xac',
                        _pushdata(4, kc) + b'\xad')
    pushdata_leaves = tuple(RevealedLeaf(192, raw) for raw in (
        _pushdata(1, xa) + b'\xac', _pushdata(2, xb) + b'\xad', _pushdata(4, xc) + b'\xba'))
    edge_targets('Keys pushed by OP_PUSHDATA1/2/4 are qualifying pushes, in scripts and in leaves',
                 [(_p2wsh(script), rest) for script in pushdata_scripts] +
                 [(b'\x52\x20' + leaf_hashes(item)[0], rest) for item in pushdata_leaves],
                 scripts=pushdata_scripts, leaves=pushdata_leaves, active=True)
    key_hash_scripts = tuple(_p2pkh(encoding) for encoding in ea)
    edge_targets('A key-hash push qualifies for each of the six encodings in E',
                 [(_p2wsh(script), rest) for script in key_hash_scripts],
                 keys=(xa,), scripts=key_hash_scripts)
    push_only = _push(ka) + b'\x75\x51'
    edge_targets('A key-hash push refers to a key that is published only by another revealed script',
                 [(_p2wsh(_p2pkh(ka)), rest), (_p2wsh(push_only), unknown), (_p2pkh(ka), rest)],
                 scripts=(push_only, _p2pkh(ka)))
    push_only_leaf = RevealedLeaf(192, _push(xa) + b'\x75\x51')
    hash_only_leaf = RevealedLeaf(192, _p2pkh(xa))
    edge_targets('A key-hash push in a leaf refers to an x-only key that is published only by '
                 'another revealed leaf',
                 [(b'\x52\x20' + leaf_hashes(hash_only_leaf)[0], rest),
                  (b'\x52\x20' + leaf_hashes(push_only_leaf)[0], unknown)],
                 leaves=(push_only_leaf, hash_only_leaf), active=True)
    hash_first = _push(hash160(ka)) + b'\x78\xa9\x88\xac'
    edge('A key-hash push qualifies wherever it stands: <hash> OP_OVER OP_HASH160 '
         'OP_EQUALVERIFY OP_CHECKSIG',
         _p2wsh(hash_first), rest, keys=(ka,), scripts=(hash_first,))
    # Leaves <x> OP_CHECKSIG <opcode>, with opcodes around the ends of each OP_SUCCESSx range.
    leaf_script_a = _push(xa) + b'\xac'
    for desc, cases in (
            ('OP_SUCCESSx list: 80 and its neighbours 79 and 81',
             ((79, rest), (80, unknown), (81, rest))),
            ('OP_SUCCESSx list: 98 and its neighbours 97 and 99',
             ((97, rest), (98, unknown), (99, rest))),
            ('OP_SUCCESSx list: range 126-129 and its neighbours',
             ((125, rest), (126, unknown), (127, unknown), (128, unknown), (129, unknown),
              (130, rest))),
            ('OP_SUCCESSx list: range 131-134 and its neighbours',
             ((130, rest), (131, unknown), (132, unknown), (133, unknown), (134, unknown),
              (135, rest))),
            ('OP_SUCCESSx list: 137-138 and their neighbours',
             ((136, rest), (137, unknown), (138, unknown), (139, rest))),
            ('OP_SUCCESSx list: 141-142 and their neighbours',
             ((140, rest), (141, unknown), (142, unknown), (143, rest))),
            ('OP_SUCCESSx list: range 149-153 and its neighbours',
             ((148, rest), (149, unknown), (150, unknown), (151, unknown), (152, unknown),
              (153, unknown), (154, rest))),
            ('OP_SUCCESSx list: range 187-254 and its neighbours',
             ((186, rest), (187, unknown), (188, unknown), (220, unknown), (253, unknown),
              (254, unknown), (255, rest))),
            ('Opcodes outside the OP_SUCCESSx list do not disqualify an otherwise qualifying leaf',
             ((101, rest), (102, rest), (106, rest), (171, rest), (176, rest), (179, rest),
              (185, rest)))):
        opcode_leaves = tuple(RevealedLeaf(192, leaf_script_a + bytes([op])) for op, _ in cases)
        edge_targets(desc, [(b'\x52\x20' + leaf_hashes(item)[0], level)
                            for item, (_, level) in zip(opcode_leaves, cases)],
                     leaves=opcode_leaves, active=True)
    # Relations that do not exist for the output type of the target; the last targets are controls.
    multisig_ab = b'\x52' + _push(ka) + _push(kb) + b'\x52\xae'
    edge_targets('20-byte hash relations are per output type',
                 [(_p2sh(ka), spend), (_p2pkh(_p2wpkh(ka)), spend), (_p2wpkh(_p2wpkh(ka)), spend),
                  (_p2pkh(multisig_ab), spend), (_p2wpkh(multisig_ab), spend),
                  (_p2pkh(_p2wsh(multisig_ab)), spend),
                  (_p2sh(multisig_ab), rest), (_p2pkh(ka), rest)],
                 keys=(ka, kb), scripts=(multisig_ab,))
    keyed = RevealedLeaf(192, leaf_script_a, (hashlib.sha256(_FIXTURE_TAG + b's1').digest(),))
    keyless = RevealedLeaf(192, no_sig)
    edge_targets('32-byte commitments are per output type: scripts do not open P2MR, leaves do '
                 'not open P2WSH',
                 [(b'\x00\x20' + leaf_hashes(keyed)[0], spend),
                  (b'\x00\x20' + leaf_hashes(keyed)[1], spend),
                  (b'\x00\x20' + leaf_hashes(keyless)[0], spend),
                  (b'\x52\x20' + hashlib.sha256(multisig_ab).digest(), spend),
                  (b'\x52\x20' + hashlib.sha256(no_sig).digest(), spend),
                  (b'\x52\x20' + leaf_hashes(keyed)[1], rest), (_p2wsh(no_sig), unknown)],
                 scripts=(multisig_ab, no_sig), leaves=(keyed, keyless), active=True)
    p2pk_a = _push(ka) + b'\xac'
    edge_targets('Only the P2SH-P2WPKH redeem script is rebuilt from a published key, not '
                 '<key> OP_CHECKSIG or the P2PKH script',
                 [(_p2wsh(p2pk_a), spend), (_p2sh(p2pk_a), spend), (_p2sh(_p2wsh(p2pk_a)), spend),
                  (_p2sh(_p2pkh(ka)), spend), (_p2wsh(_p2pkh(ka)), spend),
                  (_p2wsh(b'\x51' + _push(ka) + b'\x51\xae'), spend), (_p2sh(_p2wpkh(ka)), rest)],
                 keys=(ka,))
    # Own-spend counts, and how evidence entries are read.
    edge('P2PKH with an own-spend count of 2 and incomplete history',
         b'\x76\xa9\x14' + h20 + b'\x88\xac', rest, count=2, complete=False)
    edge('P2WSH with a positive spend count, complete history and no revealed script',
         b'\x00\x20' + h32, spend, count=1)
    edge('P2MR with a positive spend count, complete history and no revealed leaf',
         b'\x52\x20' + h32, spend, count=1, active=True)
    edge('An invalid published_keys entry does not discard the valid entries next to it',
         _p2pkh(ka), rest, keys=(bad, ka), complete=False)
    key_leaf = RevealedLeaf(192, ka)
    edge_targets('A revealed leaf script that is itself a SEC key publishes that key',
                 [(_p2pkh(ka), rest), (b'\x52\x20' + leaf_hashes(key_leaf)[0], unknown)],
                 leaves=(key_leaf,), active=True)
    # Readings of the text that no vector above rules out.
    edge_targets('A revealed P2SH-P2WPKH redeem script whose key is not published',
                 [(_p2sh(_p2wpkh(ka)), unknown), (_p2wpkh(ka), spend)], scripts=(_p2wpkh(ka),))
    edge_targets('A revealed P2SH-P2WSH redeem script whose witness script is not revealed',
                 [(_p2sh(_p2wsh(p2pk_a)), unknown), (_p2wsh(p2pk_a), spend)],
                 scripts=(_p2wsh(p2pk_a),))
    key_scripts = tuple(_push(encoding) + b'\xac' for encoding in key_encodings(xa))
    edge_targets('Each of the six SEC encodings of a key is a qualifying push',
                 [(_p2wsh(script), rest) for script in key_scripts], scripts=key_scripts)
    edge_targets('A script that is only OP_CHECKSIG has no key reference, although its spend '
                 'publishes the key',
                 [(_p2wsh(b'\xac'), unknown), (_p2sh(b'\xac'), unknown), (_p2pkh(ka), rest)],
                 scripts=(b'\xac',), keys=(ka,))
    edge_targets('A positive own-spend count with complete history and no published key',
                 [(_p2pkh(ka), rest), (_p2wpkh(kb), rest)], count=1)
    leaf_with, leaf_without = RevealedLeaf(192, leaf_script_a), RevealedLeaf(192, no_sig)
    same_root = (RevealedLeaf(192, leaf_with.script, leaf_hashes(leaf_without)),
                 RevealedLeaf(192, leaf_without.script, leaf_hashes(leaf_with)))
    edge_targets('One match with a key reference is enough when a match without one is listed after it',
                 [(b'\x52\x20' + leaf_hashes(same_root[0])[1], rest),
                  (_p2sh(_p2wsh(p2pk_a)), rest)],
                 scripts=(p2pk_a, _p2wsh(p2pk_a)), leaves=same_root, active=True)
    cut_length = (_push(ka) + b'\x4d\xac', _push(ka) + b'\x4e\xac\xac\xac', p2pk_a + b'\x4c')
    edge_targets('Decoding stops at a push whose length bytes are incomplete, even if the bytes left '
                 'are signature opcodes',
                 [(_p2wsh(script), level) for script, level in zip(cut_length,
                                                                   (unknown, unknown, rest))],
                 scripts=cut_length)
    edge_targets('Multisig with an empty data push in place of OP_0 for m',
                 [(empty + _push(ka) + b'\x51\xae', unknown)
                  for empty in (b'\x4c\x00', b'\x4d\x00\x00')])
    delay = b'\x01\x05\xb2\x75\xac'  # <5> OP_CHECKSEQUENCEVERIFY OP_DROP OP_CHECKSIG
    delayed, delayed_leaf = _push(ka) + delay, RevealedLeaf(192, _push(xa) + delay)
    edge_targets('Another push may stand between the key push and the signature opcode',
                 [(_p2wsh(delayed), rest), (b'\x52\x20' + leaf_hashes(delayed_leaf)[0], rest)],
                 scripts=(delayed,), leaves=(delayed_leaf,), active=True)
    hash_lock = b'\xa8' + _push(xb) + b'\x88' + p2pk_a
    edge_targets('A 32-byte push in a revealed script is not a published key, even if it is an '
                 'x-coordinate',
                 [(_p2pkh(kb), spend), (_p2wpkh(b'\x03' + xb), spend), (_p2wsh(hash_lock), rest)],
                 scripts=(hash_lock,))
    extraction = []

    def extraction_case(label, desc, prevout, script_sig, witness, keys=(), revealed=(), leaves=(),
                        outputs=(), targets=(), active=False, coinbase=False, complete=False):
        tx = _serialize_tx([(coinbase, script_sig, witness)], outputs)
        # Extraction fixtures list the full set of expected x-coordinates.
        expected = _evidence_json(keys, revealed, leaves, count=None, complete=False, active=active)
        extraction.append({'id': label, 'description': desc, 'tx': tx.hex(),
                           'prevout_scripts': [None if coinbase else prevout.hex()],
                           'bip360_active': active,
                           'expected_evidence': expected,
                           'classifications': [{'script_pubkey': s.hex(), 'expected': e}
                                               for s, e in targets]})
        if complete:
            extraction[-1]['classification_complete'] = True

    extraction_case('E-a', 'P2WPKH spend publishes key', _p2wpkh(k), b'', (b'sig', k), keys=(_G,),
                    targets=((_p2wpkh(k), rest),))
    extraction_case('E-b', 'P2WSH 2-of-2 reveals script and keys', _p2wsh(multisig), b'',
                    (b'', b'sig1', b'sig2', multisig), keys=(_G, _G2), revealed=(multisig,),
                    targets=((_p2wsh(multisig), rest),))
    hash_leaf = b'\xa8' + _push(_G2) + b'\x87'
    tr = b'\x51\x20' + _G
    control = b'\xc0' + _G
    extraction_case('E-c', 'Valid x-coordinate in a hash operand counts as published',
                    tr, b'', (hash_leaf, control),
                    keys=(_G, _G2), leaves=(RevealedLeaf(192, hash_leaf),),
                    targets=((_p2wpkh(k2), rest), (tr, rest)))
    extraction_case('E-d', 'Tapscript CHECKSIG publishes x-only key', tr, b'', (leaf_script, control),
                    keys=(_G, _G2), leaves=(RevealedLeaf(192, leaf_script),),
                    targets=((_p2wpkh(k2), rest),))
    extraction_case('E-e', 'OP_RETURN pushes a published key', b'\x51', b'', (), keys=(_G,),
                    outputs=(b'\x6a' + _push(k),), targets=((_p2pkh(k), rest), (b'\x6a', unknown)))
    extraction_case('E-f', 'Coinbase scriptSig publishes key', None, _push(k), (), keys=(_G,),
                    coinbase=True, targets=((_p2pkh(k), rest),))
    extraction_case('E-g', 'P2SH-P2WSH reveals both scripts', _p2sh(_p2wsh(multisig)),
                    _push(_p2wsh(multisig)), (b'', b'sig', multisig), keys=(_G, _G2),
                    revealed=(_p2wsh(multisig), multisig),
                    targets=((_p2sh(_p2wsh(multisig)), rest), (_p2wsh(multisig), rest)))
    depth_zero = RevealedLeaf(192, leaf_script)
    extraction_case('E-h', 'Active P2MR depth-zero reveals leaf', b'\x52\x20' + leaf_hashes(depth_zero)[0],
                    b'', (leaf_script, b'\xc1'), keys=(_G2,), leaves=(depth_zero,), active=True,
                    targets=((b'\x52\x20' + leaf_hashes(depth_zero)[0], rest),))
    extraction_case('E-i', 'P2TR path opens P2MR root', tr, b'', (leaf.script, control + b''.join(leaf.path)),
                    keys=(_G, _G2), leaves=(leaf,), active=True,
                    targets=((b'\x52\x20' + root, rest),))
    extraction[-1]['classifications'][0].update(bip='history-08',
                                                 description=history_by_id['H11']['description'])
    deep = RevealedLeaf(192, leaf_script, leaf.path + (hashlib.sha256(b'sibling2').digest(),))
    extraction_case('E-j', 'Intermediate branch matches but siblings do not', tr, b'',
                    (deep.script, control + b''.join(deep.path)), keys=(_G, _G2), leaves=(deep,), active=True,
                    targets=tuple((b'\x52\x20' + h, rest) for h in leaf_hashes(deep)) +
                            tuple((b'\x52\x20' + h, unknown) for h in deep.path))
    extraction_case('E-k', 'Annex stripped before path extraction', tr, b'',
                    (leaf_script, control, b'\x50annex'), keys=(_G, _G2), leaves=(depth_zero,),
                    targets=((_p2wpkh(k2), rest),))
    extraction_case('E-l', 'Malformed control block skipped', tr, b'', (leaf_script, b'\xc0' + _G + b'\x00'),
                    targets=((_p2wpkh(k2), unknown),))
    extraction_case('E-m', 'P2MR-form script path reveals leaf before activation',
                    b'\x52\x20' + root, b'', (leaf_script, b'\xc1' + b''.join(leaf.path)),
                    keys=(_G2,), leaves=(leaf,),
                    targets=((_p2wpkh(k2), rest), (b'\x52\x20' + root, unknown)))
    extraction_case('E-n', 'Unknown leaf version still reveals scripts and SEC keys', tr, b'',
                    (_push(k2) + _push(_G2) + b'\xac', b'\xc2' + _G), keys=(_G, _G2),
                    leaves=(RevealedLeaf(194, _push(k2) + _push(_G2) + b'\xac'),),
                    targets=((_p2wpkh(k2), rest),))
    extraction_case('E-o', 'Output key published; nested push data not rescanned', b'\x51', b'', (),
                    outputs=(b'\x51\x20' + _G2, _push(_push(k))), keys=(_G2,),
                    targets=((_p2wpkh(k2), rest), (_p2wpkh(k), unknown)))
    pushes = (b'\x00' + b'\x4c\x21' + k + b'\x4d\x21\x00' + k2 +
              b'\x4e\x21\x00\x00\x00' + k + b'\x4c\xff' + _push(bytes.fromhex(
                  '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9')))
    extraction_case('E-p', 'Non-minimal pushes decoded until truncated push', b'\x51', pushes, (),
                    keys=(_G, _G2), targets=((_p2pkh(k), rest), (_p2pkh(k2), rest)))
    for op in (173, 186):
        script = b'\x4c\x20' + _G2 + bytes([op])
        extraction_case('E-q%d' % op, 'Non-minimal x-only push before signature opcode', tr, b'',
                        (script, control), keys=(_G, _G2), leaves=(RevealedLeaf(192, script),),
                        targets=((_p2wpkh(k2), rest),))
    extraction_case('E-r', 'Unknown leaf version still publishes x-only pushes', tr, b'',
                    (leaf_script, b'\xc2' + _G), keys=(_G, _G2),
                    leaves=(RevealedLeaf(194, leaf_script),),
                    targets=((_p2wpkh(k2), rest),))
    early = b'\x50' + _push(k2)
    extraction_case('E-s', 'OP_SUCCESS does not stop script decoding', tr, b'',
                    (early, control), keys=(_G, _G2), leaves=(RevealedLeaf(192, early),),
                    targets=((_p2wpkh(k2), rest),))
    mixed_tx = _serialize_tx([(False, _push(k), ()), (False, b'', (b'sig', k2))],
                             (b'\x6a' + _push(k),))
    extraction.append({'id': 'E-t', 'description': 'Mixed legacy and witness inputs',
                       'tx': mixed_tx.hex(), 'prevout_scripts': [b'\x51'.hex(), _p2wpkh(k2).hex()],
                       'bip360_active': False,
                       'expected_evidence': _evidence_json((_G, _G2), count=None, complete=False),
                       'classifications': [{'script_pubkey': _p2wpkh(k2).hex(), 'expected': rest}]})
    extraction_case('E-u', 'P2MR control byte with lowest bit clear reveals nothing',
                    b'\x52\x20' + leaf_hashes(depth_zero)[0], b'', (leaf_script, b'\xc0'), active=True,
                    targets=((b'\x52\x20' + leaf_hashes(depth_zero)[0], unknown),
                             (_p2wpkh(k2), unknown)))
    extraction_case('E-v', 'P2TR-form script path reveals leaf and internal key before activation',
                    tr, b'', (leaf_script, control), keys=(_G, _G2), leaves=(depth_zero,),
                    complete=True, targets=((_p2wpkh(k2), rest),))
    p2pk = _push(k) + b'\xac'
    extraction_case('E-w', 'Pre-BIP16 P2SH-form spend reveals the matching OP_1 item',
                    _p2sh(b'\x01'), _push(p2pk) + b'\x75\x51', (),
                    revealed=(b'\x01',), complete=True,
                    targets=((_p2wpkh(k), spend), (_p2wsh(p2pk), spend), (_p2wsh(b'\x01'), unknown)))
    extraction_case('E-w-wsh', 'Pre-BIP16 P2SH-form spend reveals nested witness script',
                    _p2sh(_p2wsh(p2pk)), _push(k2) + _push(_p2wsh(p2pk)),
                    (k2, p2pk), keys=(_G, _G2), revealed=(_p2wsh(p2pk), p2pk),
                    complete=True,
                    targets=((_p2wpkh(k), rest), (_p2wsh(p2pk), rest), (_p2wpkh(k2), rest)))
    extraction_case('E-x-wpkh', 'Plain P2WPKH witness x-coordinate is not published',
                    _p2wpkh(k), b'', (_G,), complete=True,
                    targets=((_p2pkh(k), spend),))
    extraction_case('E-x-wsh', 'Plain P2WSH witness x-coordinate is not published',
                    _p2wsh(no_sig), b'', (_G, no_sig), revealed=(no_sig,), complete=True,
                    targets=((_p2wpkh(k), spend),))
    extraction_case('E-x-sig', 'scriptSig x-coordinate push is not published',
                    b'\x51', _push(_G), (), complete=True,
                    targets=((_p2wpkh(k), spend),))
    extraction_case('E-x-output', 'Non-P2TR output x-coordinate push is not published',
                    b'\x51', b'', (), outputs=(_push(_G) + b'\xac',), complete=True,
                    targets=((_p2wpkh(k), spend),))
    extraction_case('E-y', 'Active P2MR depth-two path exposes computed hashes only',
                    b'\x52\x20' + leaf_hashes(deep)[-1], b'',
                    (deep.script, b'\xc1' + b''.join(deep.path)), keys=(_G2,),
                    leaves=(deep,), active=True, complete=True,
                    targets=tuple((b'\x52\x20' + h, rest) for h in leaf_hashes(deep)) +
                            tuple((b'\x52\x20' + h, spend) for h in deep.path) +
                            ((_p2pkh(k2), rest),))
    targets = extraction[-1]['classifications']
    targets[len(deep.path)].update(bip='history-07', description=history_by_id['H17']['description'])
    targets[-1].update(bip='history-10', description=history_by_id['H14']['description'])
    long_leaf = RevealedLeaf(192, leaf_script + b'\x61' * 219)
    # A literal, so that the vector does not depend on this file's own CompactSize code.
    long_root = bytes.fromhex('3bd74efb39ac37e1ff10e567f54f0d50775a154944be1426fa460751769a0126')
    long_p2mr = b'\x52\x20' + long_root
    extraction_case('E-z', '253-byte leaf uses CompactSize fd fd 00',
                    long_p2mr, b'',
                    (long_leaf.script, b'\xc1'), keys=(_G2,), leaves=(long_leaf,), active=True,
                    targets=((long_p2mr, rest),))
    nop_leaf = RevealedLeaf(192, _push(_G2) + b'\x61\xac')
    extraction_case('E-aa', 'Tapscript key push separated from CHECKSIG by OP_NOP',
                    tr, b'', (b'sig', nop_leaf.script, control), keys=(_G, _G2),
                    leaves=(nop_leaf,), targets=((_p2pkh(k2), rest),), complete=True)
    stack_leaf = RevealedLeaf(192, b'\xac', leaf.path)
    extraction_case('E-ab', 'P2MR witness stack publishes an x-only key',
                    b'\x52\x20' + leaf_hashes(stack_leaf)[-1], b'',
                    (b'sig', _G2, stack_leaf.script, b'\xc1' + b''.join(stack_leaf.path)),
                    keys=(_G2,), leaves=(stack_leaf,), targets=((_p2pkh(k2), rest),), active=True)
    extraction_case('E-ac', 'P2WSH witness script is itself a public key',
                    _p2wsh(key_script), b'', (key_script,), keys=(key_script[1:],),
                    revealed=(key_script,), targets=((_p2pkh(key_script), rest),))
    extraction_case('E-ad', 'P2SH selects the matching push before a dropped push',
                    _p2sh(b'\x51'), bytes.fromhex('0151015275'), (),
                    revealed=(b'\x51',), complete=True,
                    targets=((_p2wsh(b'\x51'), unknown), (_p2wsh(b'\x52'), spend)))
    extraction_case('E-ae', 'Nested P2WSH requires the last witness item to match',
                    _p2sh(_p2wsh(no_sig)), _push(_p2wsh(no_sig)), (no_sig, p2pk),
                    revealed=(_p2wsh(no_sig),), complete=True,
                    targets=((_p2wsh(no_sig), spend), (_p2wsh(p2pk), spend), (_p2wpkh(k), spend)))
    max_path = (b'\x11' * 32,) * 128
    for kind, prev, prefix, internal in (
            ('mr', long_p2mr, b'\xc1', ()),
            ('tr', tr, control, (_G,))):
        block = prefix + b''.join(max_path)
        deepest = RevealedLeaf(192, leaf_script, max_path)
        extraction_case('E-' + kind + '-128', 'Control block at maximum Merkle depth 128',
                        prev, b'', (leaf_script, block), keys=internal + (_G2,),
                        leaves=(deepest,), active=True,
                        targets=((_p2pkh(k2), rest),
                                 (b'\x52\x20' + leaf_hashes(deepest)[-1], rest)))
        extraction_case('E-' + kind + '-129', 'Control block exceeding maximum Merkle depth 128',
                        prev, b'', (leaf_script, block + max_path[0]),
                        targets=((_p2pkh(k2), unknown),))
    v50_leaf = RevealedLeaf(0x50, leaf_script)
    v50_dest = b'\x52\x20' + leaf_hashes(v50_leaf)[0]
    extraction_case('E-mr-51', 'P2MR leaf version 0x50 (control byte 0x51) with annex',
                    v50_dest, b'', (leaf_script, b'\x51', b'\x50annex'), keys=(_G2,),
                    leaves=(v50_leaf,), active=True, complete=True,
                    targets=((v50_dest, unknown),))
    extraction_case('E-mr-50', 'Two witness items ending in 0x50 annex marker reveal nothing',
                    v50_dest, b'', (leaf_script, b'\x50'), active=True, complete=True,
                    targets=((v50_dest, spend),))
    k3 = b'\x02' + g3
    u1, u2, u3 = (key_encodings(x)[2] for x in (_G, _G2, g3))
    legacy_tx = _serialize_tx([(False, _push(b'sig') + _push(u1), ()), (False, b'', (b'sig', u2))],
                              (_push(u3) + b'\xac',))
    extraction.append({'id': 'E-af',
                       'description': 'P2PKH spend, P2WPKH witness and P2PK output publish '
                                      'uncompressed keys',
                       'tx': legacy_tx.hex(),
                       'prevout_scripts': [_p2pkh(u1).hex(), _p2wpkh(u2).hex()],
                       'bip360_active': False,
                       'expected_evidence': _evidence_json((_G, _G2, g3), count=None, complete=False),
                       'classifications': [{'script_pubkey': _p2wpkh(k).hex(), 'expected': rest},
                                           {'script_pubkey': _p2pkh(k2).hex(), 'expected': rest},
                                           {'script_pubkey': _p2pkh(k3).hex(), 'expected': rest}]})
    extraction_case('E-ag', 'P2SH-P2WPKH spend reveals the 22-byte redeem script and publishes the key',
                    _p2sh(_p2wpkh(k3)), _push(_p2wpkh(k3)), (b'sig', k3), keys=(g3,),
                    revealed=(_p2wpkh(k3),),
                    targets=((_p2sh(_p2wpkh(k3)), rest), (_p2pkh(k3), rest)))
    hash_check = RevealedLeaf(192, _p2pkh(_G2))
    extraction_case('E-ah', 'P2TR spend whose internal key is not a valid key reveals its leaf '
                    'and publishes a witness item before the leaf script',
                    tr, b'', (_G2, hash_check.script, b'\xc1' + b'\xff' * 32),
                    keys=(_G2,), leaves=(hash_check,), active=True,
                    targets=((b'\x52\x20' + leaf_hashes(hash_check)[0], rest),
                             (_p2pkh(k2), rest)))
    items = ((_p2sh(b''), b'\x00', ()), (_p2sh(b'\x81'), b'\x4f', ()),
             (_p2sh(b'\x10'), b'\x60', ()), (_p2sh(b'\x01'), b'\x01\x51', ()),
             (_p2wsh(b'\x51'), b'', (b'\x51', b'\x52')))
    extraction.append({'id': 'E-ai',
                       'description': 'P2SH items from OP_0, OP_1NEGATE and OP_16; a push and a '
                                      'last witness item that match nothing',
                       'tx': _serialize_tx([(False, sig, wit) for _, sig, wit in items], ()).hex(),
                       'prevout_scripts': [prev.hex() for prev, _, _ in items],
                       'bip360_active': False,
                       'expected_evidence': _evidence_json((), (b'', b'\x81', b'\x10'),
                                                           count=None, complete=False),
                       'classifications': [{'script_pubkey': s.hex(), 'expected': e} for s, e in (
                           (_p2sh(b''), unknown), (_p2sh(b'\x81'), unknown),
                           (_p2sh(b'\x10'), unknown), (_p2sh(b'\x51'), spend),
                           (_p2wsh(b'\x51'), spend), (_p2wsh(b'\x52'), spend))],
                       'classification_complete': True})
    items = ((b'\x51\x20' + g3, (leaf_script, b'\x50' + _G)),
             (long_p2mr, (_G2, leaf_script, b'\xc1\x01')),
             (b'\x51', (_push(k),)))
    extraction.append({'id': 'E-aj',
                       'description': 'A two-item witness ending in a 0x50 item, a control block '
                                      'of invalid length and a push inside a witness item reveal '
                                      'and publish nothing',
                       'tx': _serialize_tx([(False, b'', wit) for _, wit in items], ()).hex(),
                       'prevout_scripts': [prev.hex() for prev, _ in items],
                       'bip360_active': True,
                       'expected_evidence': _evidence_json(count=None, complete=False, active=True),
                       'classifications': [{'script_pubkey': s.hex(), 'expected': e} for s, e in (
                           (v50_dest, spend), (_p2pkh(k), spend), (_p2pkh(k2), spend))],
                       'classification_complete': True})

    # extraction_case for several inputs, each given as (prevout, scriptSig, witness).
    def multi_input_case(label, desc, inputs, **kwargs):
        extraction_case(label, desc, *inputs[0], **kwargs)
        tx = _serialize_tx([(False, script_sig, witness) for _, script_sig, witness in inputs],
                           kwargs.get('outputs', ()))
        extraction[-1].update(tx=tx.hex(), prevout_scripts=[prev.hex() for prev, _, _ in inputs])

    # Script decoding in output scripts and in the scriptSig of P2SH spends. The signature
    # placeholders have the sizes of an ECDSA and of a Schnorr signature.
    ecdsa_sig, schnorr_sig = b'\x30' + b'\x00' * 70, b'\x01' * 64
    extraction_case('E-ak', 'Every opcode 0x4f..0xff is one byte and decoding continues: a key '
                    'pushed after all of them in an output script is published',
                    b'\x51', b'', (), outputs=(bytes(range(0x4f, 0x100)) + _push(ka),),
                    keys=(xa,), targets=((_p2pkh(ka), rest),))
    extraction_case('E-al', 'Incomplete pushes in output scripts: nothing after the opcode is a '
                    'push, pushes before it are kept',
                    b'\x51', b'', (), keys=(xb,), complete=True,
                    outputs=(b'\x22' + ka, _push(kb) + b'\x4c\xff\x00', b'\x4c\xff' + _push(kc)),
                    targets=((_p2pkh(ka), spend), (_p2pkh(kb), rest), (_p2pkh(kc), spend)))
    redeem75 = b'\x02\x90\x00\xb2\x75' + _push(ka) + b'\xad' + _push(kb) + b'\xac'
    extraction_case('E-am', 'P2SH redeem script of 75 bytes pushed by opcode 0x4b, the largest direct push',
                    _p2sh(redeem75), _push(ecdsa_sig) * 2 + b'\x4b' + redeem75, (),
                    keys=(xa, xb), revealed=(redeem75,),
                    targets=((_p2sh(redeem75), rest), (_p2pkh(kb), rest)))
    two_of_three = tuple(b'\x52' + _push(a) + _push(b) + _push(c) + b'\x53\xae'
                         for a, b, c in ((ka, kb, kc), (kb, kc, ka), (kc, ka, kb)))
    multi_input_case('E-an', 'P2SH redeem scripts pushed by OP_PUSHDATA1, OP_PUSHDATA2 and '
                     'OP_PUSHDATA4 (three inputs)',
                     [(_p2sh(script), b'\x00' + _push(ecdsa_sig) * 2 + _pushdata(width, script), ())
                      for width, script in zip((1, 2, 4), two_of_three)],
                     keys=(xa, xb, xc), revealed=two_of_three,
                     targets=tuple((_p2sh(script), rest) for script in two_of_three))
    extraction_case('E-ao', 'A zero-length OP_PUSHDATA1 push at the very end of a scriptSig is a '
                    'complete push',
                    _p2sh(b''), b'\x51\x4c\x00', (), revealed=(b'',), complete=True,
                    targets=((_p2sh(b''), unknown), (_p2wsh(b''), unknown)))
    multi_input_case('E-ap', 'Opcodes that push no item for the P2SH rule: 0x50, 0x61; OP_0 pushes '
                     'the empty byte string, not a single zero byte; opcode bytes are not items',
                     [(_p2sh(b'\x00'), b'\x50', ()), (_p2sh(b'\x11'), b'\x61', ()),
                      (_p2sh(b'\x00'), b'\x00', ()), (_p2sh(b'\x4f'), b'\x4f', ()),
                      (_p2sh(b'\x60'), b'\x60', ())], complete=True,
                     targets=((_p2sh(b'\x00'), spend), (_p2sh(b'\x11'), spend),
                              (_p2sh(b'\x4f'), spend), (_p2sh(b'\x60'), spend)))
    # Positions of x-only keys, leaf versions, and inputs that follow one that reveals nothing.
    extraction_case('E-aq', 'Only a P2TR output publishes its witness program as an x-only key',
                    b'\x51', b'', (), complete=True,
                    outputs=(b'\x52\x20' + xa, b'\x00\x20' + xb, b'\x53\x20' + xc,
                             b'\x6a' + _push(xd)),
                    targets=tuple((_p2wpkh(key), spend) for key in (ka, kb, kc, kd)))
    x_out, x_int, x_sec, x_leaf, x_item = (_fixture_x(label) for label in (
        b'out', b'int', b'sec item', b'leaf key', b'x1'))
    tr_out, checksig_script = b'\x51\x20' + x_out, _push(x_leaf) + b'\xac'
    leaf_c0 = RevealedLeaf(192, checksig_script)
    extraction_case('E-ar', 'P2TR script path whose internal key differs from the output key; '
                    'x-only and SEC items before the leaf',
                    tr_out, b'',
                    (x_item, b'sig', b'\x02' + x_sec, checksig_script, b'\xc0' + x_int),
                    keys=(x_item, x_sec, x_leaf, x_int), leaves=(leaf_c0,),
                    targets=((_p2wpkh(b'\x02' + x_int), rest), (_p2wpkh(b'\x02' + x_item), rest),
                             (_p2wpkh(b'\x02' + x_sec), rest), (_p2wpkh(b'\x02' + x_leaf), rest)))
    x_script, x_annex = _fixture_x(b'32-byte leaf'), _fixture_x(b'annex', first_byte=0x50)
    extraction_case('E-as', 'A 32-byte leaf script and a 32-byte annex are not x-only positions',
                    tr_out, b'', (x_script, b'\xc0' + x_int, x_annex), keys=(x_int,),
                    leaves=(RevealedLeaf(192, x_script),), complete=True,
                    targets=((_p2wpkh(b'\x02' + x_script), spend),
                             (_p2wpkh(b'\x02' + x_annex), spend), (_p2wpkh(b'\x02' + x_int), rest)))
    leaf_50 = RevealedLeaf(0x50, checksig_script)
    extraction_case('E-at', 'P2TR leaf version 0x50 with an annex: only the last item is set aside',
                    tr_out, b'', (checksig_script, b'\x50' + x_int, b'\x50annex'),
                    keys=(x_int, x_leaf), leaves=(leaf_50,), active=True, complete=True,
                    targets=((_p2wpkh(b'\x02' + x_leaf), rest), (_p2wpkh(b'\x02' + x_int), rest),
                             (b'\x52\x20' + leaf_hashes(leaf_50)[0], unknown)))
    verify_script = _push(x_sec) + b'\xad\x51'
    leaf_00, leaf_fe = RevealedLeaf(0x00, checksig_script), RevealedLeaf(0xfe, verify_script)
    multi_input_case('E-au', 'Leaf versions 0x00 and 0xfe are revealed like any other (P2MR '
                     'control bytes 01 and ff)',
                     [(b'\x52\x20' + leaf_hashes(leaf_00)[0], b'', (checksig_script, b'\x01')),
                      (b'\x52\x20' + leaf_hashes(leaf_fe)[0], b'', (verify_script, b'\xff'))],
                     keys=(x_leaf, x_sec), leaves=(leaf_00, leaf_fe), active=True, complete=True,
                     targets=((b'\x52\x20' + leaf_hashes(leaf_00)[0], unknown),
                              (b'\x52\x20' + leaf_hashes(leaf_fe)[0], unknown),
                              (_p2wpkh(b'\x02' + x_leaf), rest), (_p2wpkh(b'\x02' + x_sec), rest)))
    extraction_case('E-av', 'A 1-byte control block reveals nothing in a P2TR spend',
                    tr_out, b'', (checksig_script, b'\xc1'), active=True, complete=True,
                    targets=((_p2wpkh(b'\x02' + x_leaf), spend),
                             (b'\x52\x20' + leaf_hashes(leaf_c0)[0], spend)))
    x_last = _fixture_x(b'z')
    k_last = b'\x02' + x_last
    last_input = (_p2wpkh(k_last), b'', (ecdsa_sig, k_last))
    multi_input_case('E-aw', 'A P2TR key-path input does not end the examination of later inputs '
                     '(two inputs)',
                     [(tr_out, b'', (schnorr_sig,)), last_input],
                     keys=(x_last,), targets=((_p2pkh(k_last), rest),))
    path129 = b''.join(hashlib.sha256(_FIXTURE_TAG + b'path %d' % i).digest() for i in range(129))
    multi_input_case('E-ax', 'Inputs whose control block is rejected do not end the examination of '
                     'later inputs (four inputs)',
                     [(tr_out, b'', (checksig_script, b'\xc0' + x_int + b'\x00')),
                      (b'\x52\x20' + h32, b'', (checksig_script, b'\xc0')),
                      (tr_out, b'', (checksig_script, b'\xc0' + x_int + path129)), last_input],
                     keys=(x_last,),
                     targets=((_p2pkh(k_last), rest), (_p2wpkh(b'\x02' + x_leaf), unknown)))
    # P2SH spends that reveal a redeem script, and spends without any witness item.
    extraction_case('E-ay', 'P2SH-wrapped pay-to-public-key-hash: the redeem script is revealed, '
                    'the key is published, the key is not a revealed script',
                    _p2sh(_p2pkh(ka)), _push(ecdsa_sig) + _push(ka) + _push(_p2pkh(ka)), (),
                    keys=(xa,), revealed=(_p2pkh(ka),), complete=True,
                    targets=((_p2sh(_p2pkh(ka)), rest), (_p2pkh(ka), rest), (_p2sh(ka), spend),
                             (_p2wsh(ka), spend)))
    extraction_case('E-az', 'P2SH spend whose scriptSig has an incomplete push after the redeem script',
                    _p2sh(p2pk_a), _push(p2pk_a) + b'\x4c\xff\x00', (),
                    keys=(xa,), revealed=(p2pk_a,), targets=((_p2sh(p2pk_a), rest),))
    multi_input_case('E-no-witness', 'Spends without any witness item reveal nothing: P2WSH, P2TR and '
                     '5220{32} (three inputs)',
                     [(_p2wsh(p2pk_a), b'', ()), (tr_out, b'', ()), (b'\x52\x20' + h32, b'', ())],
                     active=True, complete=True,
                     targets=((_p2wsh(p2pk_a), spend), (b'\x52\x20' + h32, spend)))
    uncompressed_a = key_encodings(xa)[2]
    extraction_case('E-coinbase-output', 'A P2PK output of a coinbase transaction publishes its key',
                    None, b'\x04\xff\xff\x00\x1d\x01\x04', (), keys=(xa,), coinbase=True,
                    outputs=(_push(uncompressed_a) + b'\xac',),
                    targets=((_p2pkh(uncompressed_a), rest), (_p2wpkh(ka), rest)))
    odd_leaf = RevealedLeaf(2, b'\x51', (xa,))
    extraction_case('E-control-block-key', 'A P2MR control block that is as a whole a compressed key '
                    'publishes that key; its leaf version is 0x02',
                    b'\x52\x20' + h32, b'', (b'\x51', b'\x03' + xa), keys=(xa,), leaves=(odd_leaf,),
                    active=True, targets=((_p2pkh(b'\x03' + xa), rest),
                                          (b'\x52\x20' + leaf_hashes(odd_leaf)[1], unknown)))
    leaf_a = RevealedLeaf(192, _push(xa) + b'\xac')
    wrapped = (b'\x51\x20' + xb, b'\x52\x20' + leaf_hashes(leaf_a)[0])
    multi_input_case('E-wrapped-program', 'P2SH-wrapped 5120{32} and 5220{32} programs reveal their '
                     'redeem script but no leaf (two inputs)',
                     [(_p2sh(wrapped[0]), _push(wrapped[0]), (leaf_a.script, b'\xc0' + xc)),
                      (_p2sh(wrapped[1]), _push(wrapped[1]), (leaf_a.script, b'\xc1'))],
                     revealed=wrapped, active=True, complete=True,
                     targets=((_p2sh(wrapped[0]), unknown), (_p2sh(wrapped[1]), unknown),
                              (wrapped[1], spend), (_p2pkh(ka), spend), (_p2pkh(b'\x02' + xc), spend)))
    preimage = hashlib.sha256(_FIXTURE_TAG + b'preimage').digest()
    extraction_case('E-script-hash-push', 'A 32-byte push in a witness script is not published, even '
                    'if it is an x-coordinate',
                    _p2wsh(hash_lock), b'', (ecdsa_sig, preimage, hash_lock), keys=(xa,),
                    revealed=(hash_lock,), complete=True,
                    targets=((_p2wsh(hash_lock), rest), (_p2pkh(kb), spend),
                             (_p2wpkh(b'\x03' + xb), spend)))
    extraction_case('E-lone-pushdata', 'A scriptSig that is only OP_PUSHDATA1 lacks the length byte and '
                    'pushes no item, not an empty one',
                    _p2sh(b''), b'\x4c', (), complete=True, targets=((_p2sh(b''), spend),))
    return {'schema_version': 1, 'release': RELEASE, '_license': 'CC0-1.0',
            'script_vectors': scripts, 'history_vectors': history,
            'classification_vectors': edges, 'extraction_vectors': extraction,
            'evidence_notes': [
                'published_keys may hold keys in any of the four encodings; entries that are not valid keys are ignored. Keys that revealed_scripts and revealed_leaves publish under the rules of BIP 362 count even when published_keys omits them; a revealed script or leaf script that is as a whole a SEC encoding publishes that key, because it is itself a scriptSig push or a witness item.',
                'own_spend_count counts confirmed spends of outputs with the vector\'s script_pubkey; null means that no count is given. complete states that history is complete. The count affects P2PKH and P2WPKH outputs only; for these, complete with a null count means that there is no such spend. Additional classification targets are judged with the same count and the same complete flag.',
                'bip360_active states whether the P2MR consensus rules are enforced at the evaluated block.',
                'expected_p2mr_pre_activation and appendix_a_actions are not requirements of BIP 362: the first is a diagnostic of the reference implementation, the second repeats the informative Appendix A.'],
            'extraction_notes': [
                'Extraction vectors are transaction-shaped parser fixtures, not valid confirmed transactions: signatures are not valid, and Taproot and P2MR outputs need not commit to the leaves that spend them.',
                'expected_evidence lists each published key once, as its 32-byte x-coordinate, and one revealed leaf per input that reveals one. Keys are not taken from prevout_scripts: the transactions that created those outputs published them.',
                'Classification targets are evaluated on the extracted evidence alone, with a null own_spend_count and with complete false unless classification_complete is true.'],
            'appendix_a_actions': {
                'EXPOSED_AT_REST': 'MIGRATE',
                'EXPOSED_ON_SPEND': 'SWEEP_WHEN_SPENDING',
                'NOT_EXPOSED': 'NONE',
                'UNDETERMINED': 'VERIFY',
            }}


def _document_rows(text):
    """Read the script block and history table in the BIP's Test Vectors section."""
    _, heading, section = text.partition('\n### Test Vectors\n')
    if not heading:
        raise ValueError('missing BIP 362 Test Vectors section')
    section = re.split(r'^#{2,3} ', section, maxsplit=1, flags=re.MULTILINE)[0]
    _, script_block, _ = section.split('```', 2)
    scripts = re.findall(r'^# (.+)\n((?:[ \t]*[0-9a-fA-F]+\n)+)=> ([A-Z_]+)$',
                         script_block, re.MULTILINE)
    rows = {'script-%02d' % i: {'description': desc, 'script_pubkey': ''.join(raw.split()),
                               'expected': level}
            for i, (desc, raw, level) in enumerate(scripts, 1)}
    _, header, table = section.partition('\n| # | Condition | Required level |\n')
    if not header:
        raise ValueError('missing BIP 362 history vector table')
    for i, line in enumerate(table.split('\n\n', 1)[0].splitlines()[1:], 1):
        _, number, desc, level, _ = line.split('|')
        if int(number) != i:
            raise ValueError('BIP 362 history rows are not numbered in order')
        rows['history-%02d' % i] = {'description': desc.strip(), 'expected': level.strip().strip('`')}
    return rows


def _run():
    checks = 0

    def check(ok, label):
        nonlocal checks
        checks += 1
        if not ok:
            raise AssertionError(label)

    with Path(__file__).with_name('test_vectors.json').open(encoding='utf-8') as f:
        vectors = json.load(f)
    check(vectors == build_vectors(), 'JSON differs from generated in-code vectors')
    document_vectors = []
    for group in ('script_vectors', 'history_vectors', 'classification_vectors'):
        for vector in vectors[group]:
            evidence = _load_evidence(vector['evidence'])
            script = bytes.fromhex(vector['script_pubkey'])
            actual = classify(script, evidence)
            check(actual.value == vector['expected'], vector['id'] + ': ' + str(actual))
            if 'expected_p2mr_pre_activation' in vector:
                result = classify_output(script, evidence)
                check(result.p2mr_pre_activation == vector['expected_p2mr_pre_activation'],
                      vector['id'] + ': pre-activation flag differs')
            if 'bip' in vector:
                document_vectors.append(vector)
            for target in vector.get('classifications', ()):
                check(classify(bytes.fromhex(target['script_pubkey']), evidence).value == target['expected'],
                      vector['id'] + ': classification differs')
    for vector in vectors['extraction_vectors']:
        extracted = extract_evidence(bytes.fromhex(vector['tx']),
                                     [None if s is None else bytes.fromhex(s)
                                      for s in vector['prevout_scripts']], vector['bip360_active'])
        expected = dict(vector['expected_evidence'])
        expected['published_keys'] = sorted(expected['published_keys'])
        expected['revealed_scripts'] = sorted(expected['revealed_scripts'])
        actual = _evidence_json(sorted(extracted.published_keys), sorted(extracted.revealed_scripts),
                                extracted.revealed_leaves, count=extracted.own_spend_count,
                                complete=extracted.complete, active=extracted.bip360_active)
        check(actual == expected, vector['id'] + ': extracted evidence differs')
        if vector.get('classification_complete', False):
            extracted = replace(extracted, complete=True)
        for target in vector['classifications']:
            check(classify(bytes.fromhex(target['script_pubkey']), extracted).value == target['expected'],
                  vector['id'] + ': classification differs')
            if 'bip' in target:
                document_vectors.append(target)
    expected_document_vectors = ['history-%02d' % row for row in range(1, 16)]
    expected_document_vectors += ['script-%02d' % row for row in range(1, 13)]
    check(sorted(vector['bip'] for vector in document_vectors) == expected_document_vectors,
          'BIP 362 vector coverage differs')
    document_path = Path(__file__).with_name('bip-0362.md')
    document_available = document_path.exists()
    if document_available:
        rows = _document_rows(document_path.read_text(encoding='utf-8'))
        check(sorted(rows) == expected_document_vectors, 'bip-0362.md vector coverage differs')
        for vector in document_vectors:
            row = rows[vector['bip']]
            check({field: vector[field] for field in row} == row,
                  vector['bip'] + ': fixture differs from bip-0362.md')
    for level, action in vectors['appendix_a_actions'].items():
        check(recommended_action(Level(level)) == action, 'action ' + level)
    for message, digest in ((b'', '9c1185a5c5e9fc54612808977ee8f548b2258d31'),
                            (b'abc', '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'),
                            (b'message digest', '5d0689ef49d2fae572b881b123a85ffa21595f36')):
        check(ripemd160_py(message).hex() == digest, 'RIPEMD-160 standard vector')
    if _hashlib_ripemd160():
        for size in (1, 55, 56, 63, 64, 65, 127, 128, 1000):
            message = bytes((7 * i + size) % 256 for i in range(size))
            check(ripemd160_py(message) == hashlib.new('ripemd160', message).digest(),
                  'RIPEMD-160 differential size ' + str(size))
    encodings = key_encodings(_G)
    check(len(set(encodings)) == 6 and all(key_x(k) == _G for k in encodings), 'six valid encodings')
    check(key_x(b'\x00' * 31 + b'\x05') is None, 'non-residue x-coordinate')
    check(list(instructions(b'\x00')) == [(0, b'')], 'OP_0 push')
    for broken in (b'\x4c', b'\x4d\x01', b'\x4e\x01\x00\x00', b'\x02\x01'):
        check(list(instructions(broken)) == [], 'incomplete push stops decoding')
    # Independent tagged-hash calculation fixes the domain separators and lengths.
    leaf = RevealedLeaf(192, b'\x51', iter((b'\x11' * 32, b'\x22' * 32)))
    tag = hashlib.sha256(b'TapLeaf').digest()
    leaf_digest = hashlib.sha256(tag + tag + b'\xc0\x01\x51').digest()
    tag = hashlib.sha256(b'TapBranch').digest()
    branch = hashlib.sha256(tag + tag + min(leaf_digest, b'\x11' * 32) +
                            max(leaf_digest, b'\x11' * 32)).digest()
    root = hashlib.sha256(tag + tag + min(branch, b'\x22' * 32) +
                          max(branch, b'\x22' * 32)).digest()
    check(leaf_hashes(leaf) == (leaf_digest, branch, root), 'independent Merkle calculation')
    try:
        RevealedLeaf(192, b'\x51', (b'\x11' * 32,) * 129)
    except ValueError:
        check(True, 'reject RevealedLeaf depth > 128')
    else:
        check(False, 'accepted RevealedLeaf depth > 128')
    tx = _serialize_tx([(False, b'', ())], (b'\x51',))
    for broken in (tx[:-1], tx + b'\x00', tx[:4] + b'\x00\x02' + tx[4:]):
        try:
            extract_evidence(broken, [b'\x51'])
        except ValueError:
            check(True, 'reject malformed transaction')
        else:
            check(False, 'accepted malformed transaction')
    for count in range(1, len(tx)):
        try:
            extract_evidence(tx[:count], [b'\x51'])
        except ValueError:
            check(True, 'reject transaction truncation')
        else:
            check(False, 'accepted transaction truncation')
    counts = [len(vectors[group]) for group in ('script_vectors', 'history_vectors',
                                               'classification_vectors', 'extraction_vectors')]
    backend = 'hashlib' if HAVE_HASHLIB_RIPEMD160 else 'pure Python'
    print('Vectors: %d script, %d history, %d classification, %d extraction' % tuple(counts))
    if document_available:
        print('BIP 362 document vectors: %d of %d match bip-0362.md' %
              (len(document_vectors), len(expected_document_vectors)))
    else:
        print('BIP 362 document vectors: %d of %d IDs checked, comparison skipped '
              '(bip-0362.md absent)' % (len(document_vectors), len(expected_document_vectors)))
    print('Checks: %d passed; RIPEMD-160: %s' % (checks, backend))
    return 0


if __name__ == '__main__':
    raise SystemExit(_run())
