import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createDfaChallenge } from './dfa-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    model = oracle.info(None)
    # model is a dict: plaintext (16 bytes), fault_round, fault_stage, row, columns
    pair = oracle.fault(0)
    # pair is a dict: column, row, correct (16 bytes), faulty (16 bytes)
    print(pair["correct"].hex(), pair["faulty"].hex())
    # TODO: call oracle.fault(column) exactly twice for every column 0 to 3,
    # find the four round-10 key bytes of each column from its two pairs,
    # then run the AES-128 key schedule backwards to get the 16-byte key.
    return bytes(16)
`;

/** Known-good chosen-location DFA program. Kept visible by the required Show
 * solution disclosure and mirrored byte-for-byte in the take-home kit. */
export const PYTHON_DFA_ATTACK = `# Worked solution: differential fault analysis of AES-128 with a byte fault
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
`;

const exercise: StudentExercise<Uint8Array> = {
  id: 'aes-dfa-recover',
  label: 'Chosen-location AES-128 fault recovery',
  description: 'Recover a fresh AES-128 key from two faulty ciphertexts for each of the four state columns.',
  inputHint:
    'Every game draws a fresh random 16-byte key, a known plaintext, a held-out block and two different nonzero fault bytes for each column. Where the fault hits is public (round 9, row 0 of the column you choose, just before MixColumns). The key and the fault bytes stay hidden.',
  apiHint:
    'async function attack(oracle) returns a 16-byte Uint8Array. info(null) returns the known plaintext and fault model. fault(column) accepts 0 through 3, exactly twice per column.',
  metric: {
    kind: 'recovery',
    explanation:
      'Success rate is the share of games that you win: you made all eight fault calls, and your 16 bytes are exactly the hidden key (the page also checks them on a fresh held-out block). The Wilson interval shows how much this rate can change by chance. A random 16-byte guess wins with probability 2^−128.',
  },
  card: withReading('challenge', {
    construction: 'AES-128 with one byte fault in row 0 of a chosen column, just before MixColumns in round 9',
    game: 'Return the exact 16-byte AES-128 key. The page also checks your key on a fresh held-out block. You win only if you made all eight fault calls.',
    budget: 'At most one info call, and exactly two fault calls for each of the four columns: 8 fault calls in every game.',
    predict: 'For one column, how many guesses for its four round-10 key bytes does one faulty ciphertext leave, and how many survive two? What success rate do you expect for a program that keeps only the guesses that fit both?',
  }),
  starter: 'async function attack(_oracle) { return new Uint8Array(16); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint:
      'def recover(oracle) -> bytes returns exactly 16 bytes. oracle.info(None), once per game, returns a dict with plaintext (bytes), fault_round, fault_stage, row and columns. oracle.fault(column) takes the column 0, 1, 2 or 3 and returns a dict with column, row, correct and faulty (16 bytes each). Call it exactly twice for every column.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(16); }',
    pythonSource: PYTHON_DFA_ATTACK,
    title: 'Intersect two quartets per column, then reverse the key schedule',
    prediction: '100% of games. In almost every game, two faulty ciphertexts leave exactly one guess for each column. In a few games in a thousand, one column keeps more than one guess; the program then tests each possible key on the known plaintext and keeps the one that gives the correct ciphertext.',
    explanation:
      'A fault in one byte before MixColumns changes four ciphertext bytes. For each guess of those four round-10 key bytes, the program undoes the last round with the inverse S-box and tests whether the four differences fit one fault byte times the MixColumns column (2, 1, 1, 3). One faulty ciphertext leaves about 2^8 guesses for a column; a second one with a different fault almost always leaves only the right guess. The whole round-10 key then gives the AES-128 key when you run the key schedule backwards. In a few games in a thousand, both pairs fit four key bytes in one row; the program then runs the schedule backwards for each possible round-10 key and keeps the key that encrypts the known plaintext to the correct ciphertext. An implementation that computes twice and compares (tab 8 shows this check) can refuse to release a faulty ciphertext; then this program gets nothing to work with. The fault here is simulated in software: this is not a physical attack, and it does not break AES without faults.',
  },
  createGame: () => createDfaChallenge(),
};

export function mountDfaChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python differential fault attack that recovers a fresh AES-128 key, and measure how often it works.',
    intro:
      'A fault is an error made on purpose while AES runs. Here one byte is changed in round 9, just before MixColumns, and four bytes of the ciphertext change. Your program gets the correct ciphertext and two faulty ciphertexts for each of the four columns. From them it finds the last round key, runs the key schedule backwards and returns the 16-byte AES-128 key.',
    rules:
      'Every game uses a fresh random key, plaintext, held-out block and fault bytes. You win a game when you made all eight fault calls and your 16 bytes are exactly the hidden key. A wrong call, a wrong return type, an error in your program or a game longer than 4 seconds stops the batch, and that game is never counted as a win. A win shows only that this simulated fault leaks the key; it does not mean that AES without faults is broken.',
    runtimeHint:
      'Every game starts your program again with a fresh Python namespace and a fresh game. Python runs in a separate worker. A game may take at most 4 seconds; a slower game is stopped, and the next Run starts clean.',
    traceHint:
      'This record shows only what your program saw: the public fault model, the columns you asked for and the ciphertext pairs. The key, the fault bytes and the held-out block are never shown or exported.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'For one column, work out which four ciphertext bytes a fault changes.',
        'For one correct and faulty pair, list the guesses for those four round-10 key bytes that fit some nonzero fault byte.',
        'Keep only the guesses that fit both pairs of the column, then run the AES-128 key schedule backwards.',
        'Compare your measured success rate with the chance of a random 16-byte guess.',
      ],
      handIn:
        'Hand in your Python program, your prediction, the exported experiment JSON (it holds your wins and the Wilson interval), and one paragraph that names the fault assumptions that make this recovery possible.',
    },
    defaultTrials: 10,
    maxTrials: 50,
    pythonKit: { href: 'aes-anatomy-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'aes-anatomy-dfa-experiment.json',
  });
}
