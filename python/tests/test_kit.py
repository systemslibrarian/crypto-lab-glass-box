from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import (  # noqa: E402
    AES_KEY_BYTES, FULL_TRACE_SAMPLES, RETAINED_SAMPLES, TRACE_BUDGET,
    Oracle, aes128_encrypt,
)


def _load_solution():
    path = ROOT / "solutions" / "difference_of_means.py"
    spec = importlib.util.spec_from_file_location("glass_box_solution", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GlassBoxKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads((ROOT / "fixtures" / "capture.json").read_text())
        cls.solution = _load_solution()

    def test_contract_constants(self) -> None:
        self.assertEqual((AES_KEY_BYTES, TRACE_BUDGET), (16, 256))
        self.assertEqual((FULL_TRACE_SAMPLES, RETAINED_SAMPLES), (16_256, 16))

    def test_aes_known_answer_is_independent_of_recovery(self) -> None:
        f = self.fixture
        self.assertEqual(
            aes128_encrypt(bytes.fromhex(f["key_hex"]), bytes.fromhex(f["aes_plaintext_hex"])).hex(),
            f["aes_ciphertext_hex"],
        )

    def test_fixture_trace_and_known_solution(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        info = oracle.info()
        self.assertEqual(info["trace_budget"], 256)
        self.assertEqual(oracle.trace(bytes(16)).hex(), self.fixture["zero_trace_hex"])

        oracle = Oracle.from_fixture(self.fixture)
        answer = self.solution.recover(oracle)
        self.assertEqual(answer.hex(), self.fixture["key_hex"])
        result = oracle.judge(answer)
        self.assertTrue(result.won)
        self.assertEqual((result.pair_matches, result.traces_used), (2, 256))

    def test_known_solution_recovers_fresh_games(self) -> None:
        for _ in range(5):
            oracle = Oracle()
            self.assertTrue(oracle.judge(self.solution.recover(oracle)).won)

    def test_wrong_types_lengths_and_budgets_fail_closed(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        with self.assertRaisesRegex(TypeError, "must return bytes"):
            oracle.judge(list(bytes(16)))
        with self.assertRaisesRegex(ValueError, "exactly 16 bytes"):
            oracle.judge(bytes(15))
        oracle.info()
        with self.assertRaisesRegex(RuntimeError, "at most one"):
            oracle.info()

        oracle = Oracle.from_fixture(self.fixture)
        for _ in range(TRACE_BUDGET):
            oracle.trace(bytes(16))
        with self.assertRaisesRegex(RuntimeError, "at most 256"):
            oracle.trace(bytes(16))

    def test_fixed_control_is_rejected(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        result = oracle.judge(bytes([0x42] * AES_KEY_BYTES))
        self.assertFalse(result.won)
        self.assertFalse(result.exact)
        self.assertLess(result.pair_matches, 2)


if __name__ == "__main__":
    unittest.main()
