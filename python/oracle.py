"""Home-practice model of the Glass Box DCA contract.

The browser remains authoritative: it selects bits from the production
Chow-style table trace.  This module mirrors the wire schema, fresh-key rule,
chosen-plaintext budget, difference-of-means recovery and AES verification with
fresh eligible first-round channels.
"""
from __future__ import annotations

from dataclasses import dataclass
from random import SystemRandom

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES_KEY_BYTES = 16
TRACE_BUDGET = 256
FULL_TRACE_SAMPLES = 16_256
RETAINED_SAMPLES = 16
VERIFICATION_PAIRS = 2

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)


def aes128_encrypt(key: bytes, plaintext: bytes) -> bytes:
    if len(key) != AES_KEY_BYTES:
        raise ValueError("AES-128 needs exactly 16 key bytes")
    if len(plaintext) != 16:
        raise ValueError("AES-128 needs exactly 16 plaintext bytes")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


@dataclass(frozen=True)
class TrialResult:
    won: bool
    exact: bool
    pair_matches: int
    traces_used: int


class Oracle:
    def __init__(self, *, rng: SystemRandom | None = None) -> None:
        source = rng or SystemRandom()
        self._rng = source
        self._key = bytes(source.randrange(256) for _ in range(AES_KEY_BYTES))
        self._prediction_bits = bytes(source.randrange(8) for _ in range(AES_KEY_BYTES))
        self._flips = bytes(source.randrange(2) for _ in range(AES_KEY_BYTES))
        self._info_calls = 0
        self._trace_calls = 0

    @classmethod
    def from_fixture(cls, fixture: dict) -> "Oracle":
        oracle = cls.__new__(cls)
        oracle._rng = SystemRandom()
        oracle._key = bytes.fromhex(fixture["key_hex"])
        oracle._prediction_bits = bytes(fixture["prediction_bits"])
        oracle._flips = bytes(fixture["flips"])
        oracle._info_calls = 0
        oracle._trace_calls = 0
        return oracle

    def info(self) -> dict:
        self._info_calls += 1
        if self._info_calls > 1:
            raise RuntimeError("this game allows at most one public info call")
        return {
            "trace_budget": TRACE_BUDGET,
            "plaintext_bytes": AES_KEY_BYTES,
            "trace_bytes": RETAINED_SAMPLES // 8,
            "full_samples_per_trace": FULL_TRACE_SAMPLES,
            "retained_samples_per_trace": RETAINED_SAMPLES,
            "sample_indices": [byte * 32 + bit for byte, bit in enumerate(self._prediction_bits)],
            "prediction_bits": self._prediction_bits,
            "sbox": SBOX,
        }

    def trace(self, plaintext: bytes) -> bytes:
        self._trace_calls += 1
        if self._trace_calls > TRACE_BUDGET:
            raise RuntimeError(f"this game allows at most {TRACE_BUDGET} trace calls")
        if not isinstance(plaintext, bytes):
            raise TypeError("oracle.trace(plaintext) needs bytes")
        if len(plaintext) != AES_KEY_BYTES:
            raise ValueError("oracle.trace(plaintext) needs exactly 16 bytes")
        packed = bytearray(RETAINED_SAMPLES // 8)
        for index in range(AES_KEY_BYTES):
            value = (SBOX[plaintext[index] ^ self._key[index]] >> self._prediction_bits[index]) & 1
            value ^= self._flips[index]
            packed[index // 8] |= value << (index % 8)
        return bytes(packed)

    def judge(self, returned: object) -> TrialResult:
        if not isinstance(returned, bytes):
            raise TypeError("recover(oracle) must return bytes")
        if len(returned) != AES_KEY_BYTES:
            raise ValueError("recover(oracle) must return exactly 16 bytes")
        exact = returned == self._key
        pair_matches = 0
        for _ in range(VERIFICATION_PAIRS):
            plaintext = bytes(self._rng.randrange(256) for _ in range(AES_KEY_BYTES))
            if aes128_encrypt(returned, plaintext) == aes128_encrypt(self._key, plaintext):
                pair_matches += 1
        return TrialResult(
            won=exact and pair_matches == VERIFICATION_PAIRS,
            exact=exact,
            pair_matches=pair_matches,
            traces_used=self._trace_calls,
        )
