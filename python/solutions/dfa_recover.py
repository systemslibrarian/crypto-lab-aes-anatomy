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
_MIX_COLUMN = (2, 1, 1, 3)


def _positions(column):
    return tuple(row + 4 * ((column - row) % 4) for row in range(4))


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


def recover(oracle) -> bytes:
    model = oracle.info(None)
    if model["row"] != 0 or model["columns"] != 4:
        raise ValueError("This solution expects the published row-zero, four-column model.")
    round_10_key = bytearray(16)
    for column in range(4):
        first = _quartets(oracle.fault(column), column)
        second = _quartets(oracle.fault(column), column)
        survivors = first & second
        if len(survivors) != 1:
            raise ValueError("The two fault pairs did not isolate one key quartet.")
        quartet = next(iter(survivors))
        for row, position in enumerate(_positions(column)):
            round_10_key[position] = quartet[row]
    return _reverse_schedule(round_10_key)
