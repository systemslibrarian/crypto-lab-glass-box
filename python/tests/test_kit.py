"""Tests for the Glass Box take-home kit: the game, its rules, and the runner's separate process."""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
import run_game  # noqa: E402
from oracle import (  # noqa: E402
    AES_KEY_BYTES, FULL_TRACE_SAMPLES, RETAINED_SAMPLES, SBOX, TRACE_BUDGET, VERIFICATION_PAIRS,
    DcaGame, GameError, aes128_encrypt, build_tables, select_plan,
)

FIXTURE = json.loads((ROOT / "fixtures" / "capture.json").read_text(encoding="utf-8"))
DECISIONS = json.loads((ROOT / "fixtures" / "decisions.json").read_text(encoding="utf-8"))  # the page's tests read it too
SOLUTION = (ROOT / "solutions" / "difference_of_means.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
# The key idea removed: predict a bit of p XOR g instead of a bit of S(p XOR g).
CONTROL = SOLUTION.replace('info["sbox"][plaintext ^ guess]', "(plaintext ^ guess)")
# A program that works only if the trace bit is exactly an S-box bit, as in a leak with no encodings.
PERFECT_LEAK_ONLY = '''
def recover(oracle) -> bytes:
    info = oracle.info()
    traces = [oracle.trace(bytes([v]) * 16) for v in range(256)]
    key = bytearray(16)
    for i, bit in enumerate(info["prediction_bits"]):
        seen = [(t[i // 8] >> (i % 8)) & 1 for t in traces]
        for g in range(256):
            want = [(info["sbox"][p ^ g] >> bit) & 1 for p in range(256)]
            if seen == want or seen == [1 - w for w in want]:
                key[i] = g
                break
    return bytes(key)
'''


def fixture_game():
    key = bytes.fromhex(FIXTURE["key_hex"])
    return DcaGame(key=key, tables=build_tables(key, FIXTURE["mixing_rows"], FIXTURE["nibble_encodings"]))


def play(source, games=1, time_limit=run_game.TIME_LIMIT):
    """Play fresh games through the separate process; return the results."""
    with run_game.Runner(source, time_limit=time_limit, output=subprocess.DEVNULL) as runner:
        return [runner.play(oracle.create_game()) for _ in range(games)]


def stopped(source, game=None):
    """The message with which the runner stops this program's game."""
    with run_game.Runner(source, output=subprocess.DEVNULL) as runner:
        with self_raises(run_game.GameStopped) as caught:
            runner.play(game or fixture_game())
    return str(caught.exception)


@contextlib.contextmanager
def self_raises(kind):
    class Box:
        exception = None
    box = Box()
    try:
        yield box
    except kind as error:
        box.exception = error
    else:
        raise AssertionError(f"{kind.__name__} was not raised")


class ContractTests(unittest.TestCase):
    def test_contract_constants(self):
        self.assertEqual((AES_KEY_BYTES, TRACE_BUDGET, VERIFICATION_PAIRS), (16, 256, 2))
        self.assertEqual((FULL_TRACE_SAMPLES, RETAINED_SAMPLES), (16_256, 16))
        self.assertEqual(oracle.EXERCISES, ("glass-box-dca-key-recovery",))
        self.assertEqual(run_game.METHODS, ("info", "trace"))

    def test_fixture_plan_traces_and_aes(self):
        key = bytes.fromhex(FIXTURE["key_hex"])
        tables = build_tables(key, FIXTURE["mixing_rows"], FIXTURE["nibble_encodings"])
        plan = select_plan(tables, key)
        self.assertEqual(plan, [(p["sample_index"], p["output_bit"], p["prediction_bit"]) for p in FIXTURE["plan"]])
        game = DcaGame(key=key, tables=tables)
        info = game.info([])
        self.assertEqual(info["sample_indices"], [p["sample_index"] for p in FIXTURE["plan"]])
        self.assertEqual(list(info["prediction_bits"]), [p["prediction_bit"] for p in FIXTURE["plan"]])
        for case in FIXTURE["traces"]:
            self.assertEqual(game.trace(bytes.fromhex(case["plaintext_hex"])).hex(), case["trace_hex"])
        self.assertEqual(
            aes128_encrypt(key, bytes.fromhex(FIXTURE["aes_plaintext_hex"])).hex(), FIXTURE["aes_ciphertext_hex"]
        )

    def test_info_discloses_exactly_the_public_values(self):
        game = fixture_game()
        info = game.info([])
        self.assertEqual(sorted(info), [
            "full_samples_per_trace", "plaintext_bytes", "prediction_bits", "retained_samples_per_trace",
            "sample_indices", "sbox", "trace_budget", "trace_bytes",
        ])
        self.assertEqual(info["sbox"], SBOX)
        self.assertEqual((info["trace_budget"], info["plaintext_bytes"], info["trace_bytes"]), (256, 16, 2))
        self.assertNotIn(bytes.fromhex(FIXTURE["key_hex"]).hex(), json.dumps(run_game.wire(info)))

    def test_fresh_key_and_encodings_per_game(self):
        first, second = oracle.create_game(), oracle.create_game()
        self.assertNotEqual(first._key, second._key)
        self.assertNotEqual(first._tables, second._tables)
        with mock.patch("secrets.token_bytes", return_value=bytes(16)):
            fixed = oracle.create_game()
        self.assertEqual(fixed._key, bytes(16))  # the key really comes from secrets.token_bytes
        with self.assertRaisesRegex(ValueError, "Unknown exercise"):
            oracle.create_game("another")


class WinRuleTests(unittest.TestCase):
    def test_exact_key_wins_and_records(self):
        game = fixture_game()
        result = game.finish(bytes.fromhex(FIXTURE["key_hex"]))
        self.assertTrue(result.won)
        self.assertEqual(result.title, "AES-128 key recovered")
        self.assertEqual(result.record, {
            "exact_key": True, "withheld_pairs_matching": 2, "target_margin_valid": True,
            "traces_used": 0, "trace_budget": 256,
        })

    def test_one_wrong_byte_loses(self):
        key = bytearray.fromhex(FIXTURE["key_hex"])
        key[7] ^= 1
        result = fixture_game().finish(bytes(key))
        self.assertFalse(result.won)
        self.assertEqual((result.record["exact_key"], result.title), (False, "Key not recovered"))
        self.assertEqual(result.detail, oracle.WRONG_KEY_DETAIL)

    def test_withheld_pairs_are_required(self):
        # aes128_encrypt(answer, p) == aes128_encrypt(key, p) for pair 1 (b"a" != b"b") and pair 2 (b"c" == b"c").
        with mock.patch.object(oracle, "aes128_encrypt", side_effect=[b"a", b"b", b"c", b"c"]):
            result = fixture_game().finish(bytes.fromhex(FIXTURE["key_hex"]))
        self.assertFalse(result.won)
        self.assertEqual(result.record["withheld_pairs_matching"], 1)
        self.assertEqual(result.detail, oracle.WRONG_PAIRS_DETAIL)

    def test_declared_targets_are_required(self):
        game = fixture_game()
        game._plan = game._plan[:15]
        result = game.finish(bytes.fromhex(FIXTURE["key_hex"]))
        self.assertFalse(result.won)
        self.assertEqual(result.detail, oracle.NO_TARGET_DETAIL)


class RuleTests(unittest.TestCase):
    def assertRefused(self, call, message):
        with self.assertRaises(GameError) as caught:
            call()
        self.assertEqual(str(caught.exception), message)

    def test_plaintexts_answers_and_words_as_on_the_page(self):
        self.assertGreaterEqual(len(DECISIONS["values"]), 23)
        for case in DECISIONS["values"]:
            sent = run_game.decode(case["value"])
            with self.subTest(case["name"]):
                if case["trace"] is None:
                    self.assertEqual(fixture_game().trace(sent), fixture_game().trace(bytes(int(b) for b in sent)))
                else:
                    self.assertRefused(lambda: fixture_game().trace(sent), case["trace"])
                if case["answer"] is None:
                    self.assertFalse(fixture_game().finish(sent).won)
                else:
                    self.assertRefused(lambda: fixture_game().finish(sent), case["answer"])
        self.assertTrue(fixture_game().finish(list(bytes.fromhex(FIXTURE["key_hex"]))).won)

    def test_info_once_and_without_argument(self):
        for case in DECISIONS["info_arguments"]:
            game = fixture_game()
            with self.subTest(case["name"]):
                if case["info"] is None:
                    self.assertEqual(game.info(case["value"])["trace_budget"], 256)
                    self.assertRefused(lambda: game.info([]), DECISIONS["messages"]["second_info"])
                else:
                    self.assertRefused(lambda: game.info(case["value"]), case["info"])

    def test_result_words_as_on_the_page(self):
        for case in DECISIONS["results"]:
            told = oracle.explain(case["exact"], case["pairs"], case["targets"], case["traces"])
            self.assertEqual(told, (case["won"], case["title"], case["detail"]))

    def test_budget_is_256_and_a_broken_rule_is_final(self):
        game = fixture_game()
        for _ in range(TRACE_BUDGET):
            game.trace(bytes(16))
        self.assertRefused(lambda: game.trace(bytes(16)), DECISIONS["messages"]["over_budget"])
        self.assertRefused(lambda: game.trace(bytes(16)), DECISIONS["messages"]["ended"])
        self.assertRefused(lambda: game.finish(bytes(16)), DECISIONS["messages"]["ended"])

    def test_bad_call_still_counts(self):
        game = fixture_game()
        for _ in range(TRACE_BUDGET - 1):
            game.trace(bytes(16))
        with self.assertRaises(GameError):
            game.trace(bytes(15))  # call number 256, refused for its length
        self.assertEqual(game._traces_counted, 256)


class ProgramTests(unittest.TestCase):
    def test_solution_wins_and_control_and_starter_lose(self):
        for result in play(SOLUTION, games=5):
            self.assertTrue(result.won)
            self.assertEqual(result.record["traces_used"], 256)
        self.assertNotEqual(CONTROL, SOLUTION)
        fixed = "def recover(oracle):\n    oracle.info()\n    return bytes([0x42] * 16)\n"
        for source in (CONTROL, STARTER, PERFECT_LEAK_ONLY, fixed):
            result = play(source)[0]
            self.assertFalse(result.won)
            self.assertFalse(result.record["exact_key"])

    @unittest.skipUnless((ROOT.parent / "src" / "student-challenge.ts").exists(), "only in the lab's repository")
    def test_page_and_kit_programs_are_the_same_files(self):
        # The page imports these two files with ?raw, so this is the text students see there.
        page = (ROOT.parent / "src" / "student-challenge.ts").read_text(encoding="utf-8")
        self.assertIn("../python/starters/recover.py?raw", page)
        self.assertIn("../python/solutions/difference_of_means.py?raw", page)

    def test_program_reaches_only_info_and_trace(self):
        cheats = {
            "the key": "def recover(oracle):\n    return oracle._key\n",
            "the game": "def recover(oracle):\n    return oracle.trace.__self__._key\n",
            "set budget": "def recover(oracle):\n    oracle._traces_counted = 0\n    return bytes(16)\n",
        }
        for name, source in cheats.items():
            with self.subTest(name):
                message = stopped(source)
                self.assertTrue("has no method" in message or "read-only" in message, message)
        # A program can make its own game, or patch secrets, in its own process: neither is this game.
        own_game = "import oracle as lab\ndef recover(oracle):\n    return lab.create_game()._key\n"
        patched = "import secrets\nsecrets.token_bytes = lambda n: bytes(n)\ndef recover(oracle):\n    return bytes(16)\n"
        for source in (own_game, patched):
            self.assertFalse(play(source)[0].won)

    def test_no_game_object_in_the_program_process(self):
        source = '''
import gc
def recover(oracle):
    found = 0
    for item in gc.get_objects():
        if type(item).__name__ == "DcaGame":
            found += 1
        elif isinstance(item, dict) and isinstance(item.get("_key"), bytes) and isinstance(item.get("_tables"), list):
            found += 1
    return bytes([found]) * 16
'''
        with run_game.Runner(source, output=subprocess.DEVNULL) as runner:
            game = DcaGame(key=bytes(16))
            result = runner.play(game)
        self.assertTrue(result.won)  # the answer was 16 zero bytes: nothing was found
        # The same search finds a game made in its own process, so it can fail.
        namespace = {}
        exec(source, namespace)
        local = fixture_game()
        self.assertGreaterEqual(namespace["recover"](None)[0], 1)
        del local

    def test_first_broken_rule_ends_the_game_even_when_caught(self):
        source = '''
def recover(oracle):
    oracle.info()
    try:
        oracle.info()
    except Exception:
        pass
    return bytes(16)
'''
        self.assertEqual(stopped(source), "Call oracle.info() at most once.")
        source = '''
def recover(oracle):
    for v in range(300):
        try:
            oracle.trace(bytes([v % 256]) * 16)
        except Exception:
            break
    return bytes(16)
'''
        self.assertIn("Over budget: this game allows 256 oracle calls", stopped(source))

    def test_wrong_answers_and_errors_stop_the_batch(self):
        self.assertIn("It returned text.", stopped("def recover(oracle):\n    return '00' * 16\n"))
        self.assertIn("It got a number.", stopped("def recover(oracle):\n    oracle.trace(7)\n    return bytes(16)\n"))
        self.assertIn("but you sent 0.", stopped("def recover(oracle):\n    oracle.trace()\n    return bytes(16)\n"))
        self.assertIn("too large to send", stopped("""
def recover(oracle):
    try:
        oracle.trace([2 ** 60] * 16)
    except Exception:
        pass
    return bytes(16)
"""))
        self.assertIn("finished without returning anything", stopped("def recover(oracle):\n    oracle.info()\n"))
        self.assertIn("RuntimeError: student marker", stopped("def recover(oracle):\n    raise RuntimeError('student marker')\n"))
        self.assertIn("called exit()", stopped("def recover(oracle):\n    raise SystemExit\n"))

    def test_time_limit(self):
        with run_game.Runner("def recover(oracle):\n    while True:\n        pass\n", time_limit=0.5, output=subprocess.DEVNULL) as runner:
            with self.assertRaisesRegex(run_game.GameStopped, "exceeded its 500 ms time limit"):
                runner.play(fixture_game())

    def test_run_game_as_a_command(self):
        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "attack.py"
            program.write_text(SOLUTION, encoding="utf-8")
            done = subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), str(program), "--trials", "2"],
                capture_output=True, text=True, timeout=300,
            )
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertIn("2/2 keys recovered, success rate 100.00%", done.stdout)
            program.write_text("def recover(oracle):\n    return '00' * 16\n", encoding="utf-8")
            done = subprocess.run(
                [sys.executable, str(ROOT / "run_game.py"), str(program), "--trials", "2"],
                capture_output=True, text=True, timeout=300,
            )
            self.assertEqual(done.returncode, 1)
            self.assertIn("game 1 stopped: recover(oracle) must return bytes", done.stdout)


if __name__ == "__main__":
    unittest.main()
