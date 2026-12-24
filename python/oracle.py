"""The Glass Box Challenge game, to practise on your own computer.

Each game does what the page does for the part of the white-box program that
the trace looks at:

* a fresh random AES-128 key, and fresh random encodings for the sixteen
  first-round Type II tables (one random 32 x 32 GF(2) mixing bijection MB per
  column, and a random 4-bit bijection on each of the 8 output nibbles of each
  table), drawn with the operating system's crypto randomness (`secrets`);
* the same choice of one table output bit per key byte: the bit, and the S-box
  output bit to predict, for which the correct key byte beats every other guess
  by the widest margin. The choice uses the key; a network where some key byte
  has no such bit is drawn again, as on the page.

`oracle.trace(plaintext)` returns those sixteen bits for one plaintext. The page
reads the same bits from a run of its complete 2,032-table program; the rounds
after the first do not change them. `finish` checks the answer as the page does:
the exact key, and two fresh AES plaintext/ciphertext pairs.

run_game.py keeps every game in its own Python process. Your program runs in a
second process and reaches the game only through info() and trace().
"""

import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

EXERCISES = ("glass-box-dca-key-recovery",)
AES_KEY_BYTES = 16
TRACE_BUDGET = 256
INFO_CALLS = 1
FULL_TRACE_SAMPLES = 16_256
RETAINED_SAMPLES = 16
VERIFICATION_PAIRS = 2
MAX_DRAWS = 64
# Each column of the first round records 14 words of 32 bits: four Type II
# outputs, three XOR results, four Type III outputs and three XOR results.
COLUMN_SAMPLES = 448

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
# SHIFT_ROWS[m] is the plaintext byte that state position m = row + 4 * column reads.
SHIFT_ROWS = tuple((m % 4) + 4 * (((m // 4) + (m % 4)) % 4) for m in range(16))
MIX_COLUMNS = ((2, 3, 1, 1), (1, 2, 3, 1), (1, 1, 2, 3), (3, 1, 1, 2))

# The page's messages, word for word.
ENDED_MESSAGE = "This game has ended. Start a fresh game."
INFO_TWICE_MESSAGE = "Call oracle.info() at most once."
INFO_ARGUMENT_MESSAGE = "Call oracle.info() with no argument."
OVER_BUDGET_MESSAGE = (
    "Over budget: this game allows {budget} oracle calls, and your program made call number "
    "{call} (oracle.trace). The game ends as an error, never a win."
)
TRACE_TYPE_MESSAGE = "oracle.trace(plaintext) needs 16 bytes, such as bytes([7]) * 16. It got {kind}."
RESULT_TYPE_MESSAGE = "recover(oracle) must return bytes: the 16 key bytes, such as bytes(key). It returned {kind}."
LENGTH_MESSAGE = "Wrong length: {where} must be exactly 16 bytes (1 block), but you sent {length}."
ITEM_MESSAGE = "{where}: byte {index} is not a whole number from 0 to 255."

WON_TITLE = "AES-128 key recovered"
LOST_TITLE = "Key not recovered"
WON_DETAIL = "Your 16 bytes are the key of this game. They also encrypt two new random plaintexts as the white-box program does. Traces used: {traces} of {budget}."
WRONG_KEY_DETAIL = "Your 16 bytes are not the key of this game. One wrong byte is enough to lose: byte i of your answer must be key byte i."
WRONG_PAIRS_DETAIL = "Your 16 bytes did not encrypt the two test plaintexts as the white-box program does."
NO_TARGET_DETAIL = "This game had no leaking table bit for some key byte, so no answer could win it."


class GameError(Exception):
    """A broken rule. The game ends as an error: it is never a win or a loss."""


def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a, b):
    product = 0
    while b:
        if b & 1:
            product ^= a
        a = _xtime(a)
        b >>= 1
    return product


def _mix_word(row, value):
    """Chow's Ty_row: one S-box output byte spread over a MixColumns column (byte 0 lowest)."""
    return sum(_gmul(MIX_COLUMNS[out][row], value) << (8 * out) for out in range(4))


def _apply32(rows, value):
    """Multiply a 32-bit vector by a GF(2) matrix: output bit i is parity(rows[i] & value)."""
    out = 0
    for bit, row in enumerate(rows):
        out |= ((row & value).bit_count() & 1) << bit
    return out


def _invertible32(rows):
    rows = list(rows)
    for column in range(32):
        mask = 1 << column
        pivot = next((index for index in range(column, 32) if rows[index] & mask), None)
        if pivot is None:
            return False
        rows[column], rows[pivot] = rows[pivot], rows[column]
        for index in range(32):
            if index != column and rows[index] & mask:
                rows[index] ^= rows[column]
    return True


def random_mixing_bijection():
    """A uniformly random invertible 32 x 32 matrix over GF(2), by rejection."""
    while True:
        rows = [secrets.randbits(32) for _ in range(32)]
        if _invertible32(rows):
            return rows


def random_nibble_encoding():
    """A uniformly random bijection on 0..15 (Fisher-Yates)."""
    table = list(range(16))
    for index in range(15, 0, -1):
        other = secrets.randbelow(index + 1)
        table[index], table[other] = table[other], table[index]
    return table


def build_tables(key, mixing_rows, nibble_encodings):
    """The sixteen first-round Type II tables, indexed by state position m = row + 4 * column.

    Entry x of table m is enc_m(MB_column . Ty_row(S(x XOR key[SHIFT_ROWS[m]]))), where
    enc_m applies nibble_encodings[m][n] to nibble n of the 32-bit word.
    """
    tables = []
    for m in range(16):
        column, row = m // 4, m % 4
        key_byte = key[SHIFT_ROWS[m]]
        encoding = nibble_encodings[m]
        table = []
        for x in range(256):
            mixed = _apply32(mixing_rows[column], _mix_word(row, SBOX[x ^ key_byte]))
            table.append(sum(encoding[n][(mixed >> (4 * n)) & 15] << (4 * n) for n in range(8)))
        tables.append(table)
    return tables


# PREDICTED[b][g] has bit p set when bit b of S(p XOR g) is 1.
PREDICTED = tuple(
    tuple(sum(((SBOX[p ^ guess] >> bit) & 1) << p for p in range(256)) for guess in range(256))
    for bit in range(8)
)


def select_plan(tables, key):
    """For each key byte: (sample index, output bit, S-box bit), or None when one byte has no target.

    The score of a guess is 128 x |mean of the leak bit where the predicted bit is 1 -
    mean where it is 0| over all 256 plaintext bytes. The bit pair with the widest
    margin between the correct key byte and the best wrong guess wins; the first such
    pair in the order (output bit, S-box bit) wins a tie, as on the page.
    """
    plan = []
    for byte in range(AES_KEY_BYTES):
        m = SHIFT_ROWS.index(byte)
        column, row = m // 4, m % 4
        table = tables[m]
        best = None
        for output_bit in range(32):
            leak = 0
            for x in range(256):
                leak |= ((table[x] >> output_bit) & 1) << x
            total = leak.bit_count()
            for prediction_bit in range(8):
                scores = [abs(2 * (leak & predicted).bit_count() - total) for predicted in PREDICTED[prediction_bit]]
                correct = scores[key[byte]]
                scores[key[byte]] = -1
                margin = correct - max(scores)
                if best is None or margin > best[0]:
                    best = (margin, output_bit, prediction_bit)
        if best[0] < 1:
            return None
        plan.append((column * COLUMN_SAMPLES + row * 32 + best[1], best[1], best[2]))
    return plan


def aes128_encrypt(key, plaintext):
    encryptor = Cipher(algorithms.AES(bytes(key)), modes.ECB()).encryptor()
    return encryptor.update(bytes(plaintext)) + encryptor.finalize()


def _kind(value):
    """How the page names a value that is not bytes."""
    if value is None:
        return "nothing (None)"
    if isinstance(value, bool):
        return "True or False"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, str):
        return "text"
    return "a dict"


def _is_byte(item):
    """The page's test for one list item: a whole number from 0 to 255 (7.0 counts, True does not)."""
    if isinstance(item, bool) or not isinstance(item, (int, float)):
        return False
    return item == int(item) and 0 <= item <= 255


def read_bytes(value, where, type_message):
    """Sixteen bytes from your program, decided as on the page: bytes, or a list of numbers 0 to 255."""
    if isinstance(value, list):
        for index, item in enumerate(value):
            if not _is_byte(item):
                raise GameError(ITEM_MESSAGE.format(where=where, index=index))
        value = bytes(int(item) for item in value)
    if not isinstance(value, bytes):
        raise GameError(type_message.format(kind=_kind(value)))
    if len(value) != AES_KEY_BYTES:
        raise GameError(LENGTH_MESSAGE.format(where=where, length=len(value)))
    return value


def explain(exact, pair_matches, target_valid, traces):
    """(won, title, detail) for one finished game, in the page's words."""
    if exact and pair_matches == VERIFICATION_PAIRS and target_valid:
        return True, WON_TITLE, WON_DETAIL.format(traces=traces, budget=TRACE_BUDGET)
    if not exact:
        return False, LOST_TITLE, WRONG_KEY_DETAIL
    if pair_matches != VERIFICATION_PAIRS:
        return False, LOST_TITLE, WRONG_PAIRS_DETAIL
    return False, LOST_TITLE, NO_TARGET_DETAIL


class Result:
    __slots__ = ("won", "title", "detail", "record")

    def __init__(self, won, title, detail, record):
        self.won, self.title, self.detail, self.record = won, title, detail, record

    def __bool__(self):
        return self.won


class DcaGame:
    """One game. Its public methods are info, trace and finish; run_game.py offers your program info and trace."""

    def __init__(self, key=None, tables=None, plan=None):
        self._key = bytes(secrets.token_bytes(AES_KEY_BYTES) if key is None else key)
        if len(self._key) != AES_KEY_BYTES:
            raise ValueError("The Challenge key must be exactly 16 bytes.")
        if tables is None:
            for _ in range(MAX_DRAWS):
                mixing_rows = [random_mixing_bijection() for _ in range(4)]
                nibble_encodings = [[random_nibble_encoding() for _ in range(8)] for _ in range(16)]
                tables = build_tables(self._key, mixing_rows, nibble_encodings)
                plan = select_plan(tables, self._key)
                if plan is not None:
                    break
            else:
                raise RuntimeError("Could not sample a fresh encoding with sixteen declared first-order targets.")
        elif plan is None:
            plan = select_plan(tables, self._key)
            if plan is None:
                raise ValueError("These tables have no leaking bit for some key byte.")
        self._tables = tables
        self._plan = plan
        self._info_calls = 0
        self._traces_counted = 0
        self._traces_used = 0
        self._closed = False
        self._failure = None

    def _open(self):
        if self._failure is not None or self._closed:
            raise GameError(ENDED_MESSAGE)

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def _read(self, value, where, type_message):
        try:
            return read_bytes(value, where, type_message)
        except GameError as error:
            self._failure = error
            raise

    def info(self, argument=None):
        """Free, once: the budget, the trace format, the chosen bits and the AES S-box."""
        self._open()
        self._info_calls += 1
        if self._info_calls > INFO_CALLS:
            self._fail(INFO_TWICE_MESSAGE)
        if argument is not None and argument != []:
            self._fail(INFO_ARGUMENT_MESSAGE)
        return {
            "trace_budget": TRACE_BUDGET,
            "plaintext_bytes": AES_KEY_BYTES,
            "trace_bytes": RETAINED_SAMPLES // 8,
            "full_samples_per_trace": FULL_TRACE_SAMPLES,
            "retained_samples_per_trace": RETAINED_SAMPLES,
            "sample_indices": [sample for sample, _, _ in self._plan],
            "prediction_bits": bytes(bit for _, _, bit in self._plan),
            "sbox": SBOX,
        }

    def trace(self, plaintext):
        """Counted: the 16 chosen bits for one 16-byte plaintext, packed into 2 bytes (bit i = key byte i)."""
        self._open()
        # As on the page: the call is counted first, then its argument is checked.
        self._traces_counted += 1
        if self._traces_counted > TRACE_BUDGET:
            self._fail(OVER_BUDGET_MESSAGE.format(budget=TRACE_BUDGET, call=self._traces_counted))
        plaintext = self._read(plaintext, "oracle.trace(plaintext)", TRACE_TYPE_MESSAGE)
        packed = bytearray(RETAINED_SAMPLES // 8)
        for byte, (_, output_bit, _) in enumerate(self._plan):
            bit = (self._tables[SHIFT_ROWS.index(byte)][plaintext[byte]] >> output_bit) & 1
            packed[byte // 8] |= bit << (byte % 8)
        self._traces_used += 1
        return bytes(packed)

    def finish(self, answer):
        """Check the returned key once. A wrong type or length is an error, not a loss."""
        self._open()
        answer = self._read(answer, "recover(oracle) result", RESULT_TYPE_MESSAGE)
        self._closed = True
        exact = answer == self._key
        pair_matches = 0
        for _ in range(VERIFICATION_PAIRS):
            plaintext = secrets.token_bytes(AES_KEY_BYTES)
            if aes128_encrypt(answer, plaintext) == aes128_encrypt(self._key, plaintext):
                pair_matches += 1
        target_valid = self._plan is not None and len(self._plan) == AES_KEY_BYTES
        won, title, detail = explain(exact, pair_matches, target_valid, self._traces_used)
        record = {
            "exact_key": exact,
            "withheld_pairs_matching": pair_matches,
            "target_margin_valid": target_valid,
            "traces_used": self._traces_used,
            "trace_budget": TRACE_BUDGET,
        }
        return Result(won, title, detail, record)


def create_game(exercise=EXERCISES[0]):
    if exercise not in EXERCISES:
        raise ValueError(f"Unknown exercise {exercise!r}. This kit has: {', '.join(EXERCISES)}.")
    return DcaGame()


__all__ = ["EXERCISES", "create_game", "DcaGame", "GameError", "aes128_encrypt", "build_tables", "select_plan"]
