# Worked solution: differential fault analysis of AES-128 with a byte fault
# just before MixColumns in round 9 (Piret and Quisquater's attack).


import itertools


# Multiplication in GF(2^8), the byte field of AES.
def _gf_mul(a, b):
    out = 0
    for _ in range(8):
        if b & 1:
            out ^= a
        a = ((a << 1) ^ (0x11b if a & 0x80 else 0)) & 0xff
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


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xff


def _make_sboxes():
    forward = []
    inverse = [0] * 256
    for x in range(256):
        y = _gf_pow(x, 254) if x else 0
        value = y ^ _rotl8(y, 1) ^ _rotl8(y, 2) ^ _rotl8(y, 3) ^ _rotl8(y, 4) ^ 0x63
        forward.append(value)
        inverse[value] = x
    return tuple(forward), tuple(inverse)


_SBOX, _INV_SBOX = _make_sboxes()
# MixColumns turns a fault byte f in row 0 into the differences 2f, f, f, 3f
# in the four bytes of its column.
_MIX_COLUMN = (2, 1, 1, 3)


# After the last ShiftRows, the four bytes of a column sit at these ciphertext positions.
def _positions(column):
    return tuple(row + 4 * ((column - row) % 4) for row in range(4))


# All guesses (four bytes of the round-10 key) that fit one correct/faulty pair.
# For a key-byte guess k, undo the last round on both ciphertext bytes with the
# inverse S-box; the XOR of the two results must be 2f, f, f or 3f for one f.
def _quartets(pair, column):
    correct = pair["correct"]
    faulty = pair["faulty"]
    tables = []
    for position in _positions(column):
        by_difference = {}
        for key_byte in range(256):
            difference = _INV_SBOX[correct[position] ^ key_byte] ^ _INV_SBOX[faulty[position] ^ key_byte]
            by_difference.setdefault(difference, []).append(key_byte)
        tables.append(by_difference)

    # Try every nonzero fault byte f and keep the guesses that fit all four rows.
    candidates = set()
    for fault in range(1, 256):
        choices = [tables[row].get(_gf_mul(_MIX_COLUMN[row], fault), ()) for row in range(4)]
        if not all(choices):
            continue
        for a in choices[0]:
            for b in choices[1]:
                for c in choices[2]:
                    for d in choices[3]:
                        candidates.add((a, b, c, d))
    return candidates


def _rcon(round_number):
    value = 1
    for _ in range(1, round_number):
        value = ((value << 1) ^ (0x11b if value & 0x80 else 0)) & 0xff
    return value


# Run the AES-128 key schedule backwards: w[i - 4] = w[i] XOR T(w[i - 1]).
def _reverse_schedule(round_10_key):
    words = [None] * 44
    for index in range(40, 44):
        start = 4 * (index - 40)
        words[index] = list(round_10_key[start:start + 4])
    for index in range(43, 3, -1):
        previous = words[index - 1]
        if index % 4 == 0:
            transformed = [_SBOX[previous[1]], _SBOX[previous[2]], _SBOX[previous[3]], _SBOX[previous[0]]]
            transformed[0] ^= _rcon(index // 4)
        else:
            transformed = previous
        words[index - 4] = [a ^ b for a, b in zip(words[index], transformed)]
    return bytes(value for word in words[:4] for value in word)


# AES-128 encryption of one block. It tests a candidate key on the known
# plaintext: only the right key gives the correct ciphertext.
def _encrypt(key, block):
    words = [list(key[start:start + 4]) for start in range(0, 16, 4)]
    for index in range(4, 44):
        previous = words[index - 1]
        if index % 4 == 0:
            previous = [_SBOX[previous[1]] ^ _rcon(index // 4), _SBOX[previous[2]], _SBOX[previous[3]], _SBOX[previous[0]]]
        words.append([a ^ b for a, b in zip(words[index - 4], previous)])
    state = list(block)
    for round_number in range(11):
        if round_number > 0:
            state = [_SBOX[value] for value in state]
            state = [state[row + 4 * ((column + row) % 4)] for column in range(4) for row in range(4)]
            if round_number < 10:
                mixed = []
                for column in range(4):
                    values = state[4 * column:4 * column + 4]
                    for row in range(4):
                        out = 0
                        for index, value in enumerate(values):
                            out ^= _gf_mul((2, 3, 1, 1)[(index - row) % 4], value)
                        mixed.append(out)
                state = mixed
        round_key = [value for word in words[4 * round_number:4 * round_number + 4] for value in word]
        state = [a ^ b for a, b in zip(state, round_key)]
    return bytes(state)


def recover(oracle) -> bytes:
    model = oracle.info(None)
    if model["row"] != 0 or model["columns"] != 4:
        raise ValueError("This solution expects the published row-zero, four-column model.")
    guesses = []
    for column in range(4):
        first = _quartets(oracle.fault(column), column)
        pair = oracle.fault(column)
        second = _quartets(pair, column)
        # One pair leaves about 2^8 guesses; the right guess fits both pairs.
        survivors = first & second
        guesses.append(sorted(survivors))
    # Almost always one guess is left in every column. In a few games in a
    # thousand, one row of a column fits four key bytes for both pairs. So test
    # each possible key on the known plaintext; every pair holds its correct ciphertext.
    round_10_key = bytearray(16)
    for quartets in itertools.product(*guesses):
        for column, quartet in enumerate(quartets):
            for row, position in enumerate(_positions(column)):
                round_10_key[position] = quartet[row]
        if _encrypt(_reverse_schedule(round_10_key), model["plaintext"]) == pair["correct"]:
            break
    # The whole round-10 key gives the AES-128 key.
    return _reverse_schedule(round_10_key)
