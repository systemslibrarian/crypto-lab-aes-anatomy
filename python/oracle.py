"""Native mirror of AES Anatomy's chosen-location DFA game."""

import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

FAULT_ROW = 0
FAULT_CALLS_PER_COLUMN = 2
FAULT_BUDGET = 4 * FAULT_CALLS_PER_COLUMN
MIX_COLUMN = (2, 1, 1, 3)


class GameError(Exception):
    pass


def _gf_mul(a, b):
    out = 0
    for _ in range(8):
        if b & 1:
            out ^= a
        a = ((a << 1) ^ (0x11B if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return out


def _gf_pow(a, n):
    out = 1
    while n:
        if n & 1:
            out = _gf_mul(out, a)
        a = _gf_mul(a, a)
        n >>= 1
    return out


def _rotl8(value, amount):
    return ((value << amount) | (value >> (8 - amount))) & 0xFF


def _make_sboxes():
    forward = []
    inverse = [0] * 256
    for value in range(256):
        reciprocal = _gf_pow(value, 254) if value else 0
        item = reciprocal ^ _rotl8(reciprocal, 1) ^ _rotl8(reciprocal, 2) ^ _rotl8(reciprocal, 3) ^ _rotl8(reciprocal, 4) ^ 0x63
        forward.append(item)
        inverse[item] = value
    return tuple(forward), tuple(inverse)


SBOX, INV_SBOX = _make_sboxes()


def _rcon(round_number):
    value = 1
    for _ in range(1, round_number):
        value = ((value << 1) ^ (0x11B if value & 0x80 else 0)) & 0xFF
    return value


def expand_aes128(key):
    """AES-128 schedule recurrence only; encryption is delegated to cryptography."""
    if type(key) is not bytes or len(key) != 16:
        raise ValueError("AES-128 key must be exactly 16 bytes")
    words = [list(key[start:start + 4]) for start in range(0, 16, 4)]
    for index in range(4, 44):
        temp = words[index - 1].copy()
        if index % 4 == 0:
            temp = [SBOX[temp[1]], SBOX[temp[2]], SBOX[temp[3]], SBOX[temp[0]]]
            temp[0] ^= _rcon(index // 4)
        words.append([left ^ right for left, right in zip(words[index - 4], temp)])
    return tuple(bytes(word) for word in words)


def aes128_encrypt(key, block):
    if type(key) is not bytes or len(key) != 16 or type(block) is not bytes or len(block) != 16:
        raise ValueError("AES-128 ECB fixture inputs must be 16-byte bytes values")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def affected_positions(column):
    if type(column) is not int or not 0 <= column <= 3:
        raise ValueError("column must be from 0 through 3")
    return tuple(row + 4 * ((column - row) % 4) for row in range(4))


def fault_pair(key, plaintext, column, row, fault):
    """Construct the published last-round differential around library AES."""
    if type(row) is not int or not 0 <= row <= 3 or type(fault) is not int or not 1 <= fault <= 255:
        raise ValueError("row must be 0..3 and fault must be a nonzero byte")
    correct = aes128_encrypt(key, plaintext)
    round_10 = b"".join(expand_aes128(key)[40:44])
    faulty = bytearray(correct)
    for output_row, position in enumerate(affected_positions(column)):
        difference = _gf_mul((2, 1, 1, 3)[output_row] if row == 0 else (
            (3, 2, 1, 1) if row == 1 else (1, 3, 2, 1) if row == 2 else (1, 1, 3, 2)
        )[output_row], fault)
        before_last_sbox = INV_SBOX[correct[position] ^ round_10[position]]
        faulty[position] = SBOX[before_last_sbox ^ difference] ^ round_10[position]
    return {"column": column, "row": row, "correct": correct, "faulty": bytes(faulty)}


TITLES = {
    "won": ("AES-128 master key recovered",
            "Your 16 bytes are the hidden key, and they encrypt a fresh held-out block to the same ciphertext."),
    "incomplete": ("Not all eight fault calls were made",
                   "Call oracle.fault(column) exactly twice for each of the four columns before you return."),
    "rejected": ("Candidate key rejected",
                 "Your 16 bytes are not the hidden key."),
}


class Outcome:
    """The result of one game, with the same titles as the page. It is true only for a win."""

    def __init__(self, won, title, detail):
        self.won, self.title, self.detail = won, title, detail

    def __bool__(self):
        return self.won

    def __repr__(self):
        return f"Outcome(won={self.won}, title={self.title!r})"


class DfaGame:
    """One game. The checks run in the same order as on the page, with the same words."""

    def __init__(self, key=None, plaintext=None, heldout=None, faults=None):
        self._key = key if key is not None else secrets.token_bytes(16)
        self._plaintext = plaintext if plaintext is not None else secrets.token_bytes(16)
        self._heldout = heldout if heldout is not None else secrets.token_bytes(16)
        if any(type(value) is not bytes or len(value) != 16 for value in (self._key, self._plaintext, self._heldout)):
            raise ValueError("key, plaintext and heldout must be 16-byte bytes values")
        self._faults = faults if faults is not None else [self._distinct_faults() for _ in range(4)]
        if len(self._faults) != 4 or any(len(pair) != 2 or pair[0] == pair[1] or any(type(value) is not int or not 1 <= value <= 255 for value in pair) for pair in self._faults):
            raise ValueError("faults must hold two distinct nonzero bytes for every column")
        self._calls = [0, 0, 0, 0]
        self._counted = 0
        self._info_calls = 0
        self._closed = False
        self._failure = None

    @staticmethod
    def _distinct_faults():
        first = secrets.randbelow(255) + 1
        second = secrets.randbelow(254) + 1
        if second >= first:
            second += 1
        return first, second

    def _check(self):
        if self._failure is not None or self._closed:
            raise GameError("This game has ended. Start a fresh game.")

    def _fail(self, message):
        self._failure = GameError(message)
        raise self._failure

    def info(self, argument):
        self._check()
        self._info_calls += 1
        if self._info_calls > 1:
            self._fail("This game allows at most 1 calls to its public helper oracles.")
        if argument is not None:
            self._fail("Call info(None).")
        return {"plaintext": self._plaintext, "fault_round": 9, "fault_stage": "before MixColumns", "row": FAULT_ROW, "columns": 4}

    def fault(self, column):
        self._check()
        self._counted += 1
        if self._counted > FAULT_BUDGET:
            self._fail(f"Over budget: this game allows {FAULT_BUDGET} oracle calls, and your program made call "
                       f"number {self._counted} (oracle.fault). The game ends as an error, never a win.")
        if type(column) is not int or not 0 <= column <= 3:
            self._fail("fault(column) expects one integer column from 0 through 3.")
        index = self._calls[column]
        if index >= FAULT_CALLS_PER_COLUMN:
            self._fail(f"Column {column} allows exactly two fault calls.")
        self._calls[column] += 1
        return fault_pair(self._key, self._plaintext, column, FAULT_ROW, self._faults[column][index])

    def finish(self, answer):
        self._check()
        if type(answer) is not bytes:
            self._fail("recover(oracle) must return bytes, not text, a number or a list.")
        if len(answer) != 16:
            self._fail(f"Wrong length: recover(oracle) must be exactly 16 bytes (1 block), but you sent {len(answer)}.")
        self._closed = True
        if self._calls != [FAULT_CALLS_PER_COLUMN] * 4:
            return Outcome(False, *TITLES["incomplete"])
        heldout_match = aes128_encrypt(answer, self._heldout) == aes128_encrypt(self._key, self._heldout)
        won = heldout_match and answer == self._key
        return Outcome(won, *TITLES["won" if won else "rejected"])


EXERCISES = ("aes-dfa-recover",)


def create_game(exercise="aes-dfa-recover"):
    if exercise not in EXERCISES:
        raise ValueError(f"unknown exercise {exercise!r}")
    return DfaGame()
