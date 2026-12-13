import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import { createDfaChallenge } from './dfa-challenge';
import { withReading } from './reading';

export const PYTHON_STARTER = `def recover(oracle) -> bytes:
    model = oracle.info(None)
    plaintext = model["plaintext"]
    first_pair = oracle.fault(0)
    # TODO: collect two pairs for every column, solve the last-round
    # inverse-S-box equations, and reverse the AES-128 key schedule.
    _ = plaintext, first_pair
    return bytes(16)
`;

/** Known-good chosen-location DFA program. Kept visible by the required Show
 * solution disclosure and mirrored byte-for-byte in the take-home kit. */
export const PYTHON_DFA_ATTACK = `def _gf_mul(a, b):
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
`;

const exercise: StudentExercise<Uint8Array> = {
  id: 'aes-dfa-recover',
  label: 'Chosen-location AES-128 fault recovery',
  description: 'Recover a fresh AES-128 master key from two declared late-round fault pairs per state column.',
  inputHint:
    'Every trial samples a fresh uniform 16-byte key, known plaintext, held-out block and two distinct nonzero byte faults per column. The fault row and stage are public; the key and fault values remain hidden.',
  apiHint:
    'async function attack(oracle) returns a 16-byte Uint8Array. info(null) returns the known plaintext and fault model. fault(column) accepts 0 through 3, exactly twice per column.',
  metric: {
    kind: 'recovery',
    explanation:
      'Recovery success is the fraction of fresh trials whose 16 returned bytes exactly reproduce the sampled AES-128 key and encrypt a fresh held-out block. The Wilson interval describes sampling variation; a random key has success probability 2^−128.',
  },
  card: withReading('challenge', {
    construction: 'AES-128 with one chosen-location byte fault before round-9 MixColumns',
    game: 'Recover the exact 16-byte master key, then pass an independent held-out encryption check.',
    budget: 'One info call and exactly two fault calls for each of four columns.',
    predict: 'The published quartet-intersection program succeeds exactly in this toy model; a uniform random 16-byte return succeeds with probability 2^−128.',
  }),
  starter: 'async function attack(_oracle) { return new Uint8Array(16); }',
  python: {
    starter: PYTHON_STARTER,
    apiHint:
      'def recover(oracle) -> bytes returns exactly 16 bytes. info(None) returns plaintext bytes, fault_round, fault_stage, row and columns. fault(column: int) returns correct and faulty ciphertext bytes; use it exactly twice for every column 0–3.',
  },
  worked: {
    source: 'async function attack(_oracle) { return new Uint8Array(16); }',
    pythonSource: PYTHON_DFA_ATTACK,
    title: 'Intersect two quartets per column, then reverse the key schedule',
    prediction: 'Exact recovery in the declared chosen-location toy fault model.',
    explanation:
      'Each pair constrains four last-round-key bytes through the inverse S-box and one MixColumns fault vector. Two distinct faults isolate each quartet; the complete round-10 key determines the AES-128 master key. This is not a physical fault-injection claim or a break of fault-free AES.',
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
    goal: 'Write a Python differential-fault attack and measure exact AES-128 key recovery.',
    intro:
      'A late byte fault leaves a four-byte pattern in the ciphertext. Your program receives correct and faulty outputs from a precisely declared toy fault model, then returns the hidden master key. Repeating the game with fresh keys measures whether the differential equations and key-schedule reversal work end to end.',
    rules:
      'Every trial samples a fresh AES-128 key, plaintext, held-out block and fault values. Invalid calls, an incomplete transcript, a wrong return type, an exception or a timeout fail closed. Success applies only to this chosen-location browser model; it does not say that ordinary AES encryption is broken.',
    runtimeHint:
      'Every trial receives a fresh Python namespace and game. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript contains only the public model, call locations and ciphertext pairs. It never exports the sampled key, fault values or held-out block.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Derive the four affected ciphertext positions for one state column.',
        'Filter a last-round-key quartet with each correct/faulty pair.',
        'Intersect two candidate sets per column and reverse the AES-128 schedule.',
        'Compare measured exact recovery with the random-key baseline.',
      ],
      handIn:
        'Submit your Python program, prediction, completed run identifier, successes and Wilson interval, plus a paragraph naming the fault assumptions that make this recovery possible.',
    },
    defaultTrials: 10,
    maxTrials: 50,
    pythonKit: { href: 'aes-anatomy-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'aes-anatomy-dfa-experiment.json',
  });
}
