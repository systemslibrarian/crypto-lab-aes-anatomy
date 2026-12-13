import {
  createBudgetedGame,
  readBytes,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';
import { cipher } from './aes/cipher';
import { expand } from './aes/keyExpansion';
import { equal, type Block } from './aes/state';
import { injectRound9MixColumnsFault } from './dfa-fixture';

export const FAULT_ROW = 0;
export const FAULT_CALLS_PER_COLUMN = 2;
export const FAULT_BUDGET = 4 * FAULT_CALLS_PER_COLUMN;

export interface DfaChallengePlatform {
  randomBytes(length: number): Uint8Array;
}

const webPlatform: DfaChallengePlatform = {
  randomBytes: (length) => crypto.getRandomValues(new Uint8Array(length)),
};

function fresh(platform: DfaChallengePlatform, length: number): Uint8Array {
  const value = platform.randomBytes(length);
  if (!(value instanceof Uint8Array) || value.length !== length) {
    throw new Error('Random source returned an invalid byte string.');
  }
  return value.slice();
}

/** Draw uniformly from 1..255, rejecting 255 from the byte source. */
function nonzeroFault(platform: DfaChallengePlatform, except?: number): number {
  for (let attempt = 0; attempt < 1_024; attempt += 1) {
    const byte = fresh(platform, 1)[0]!;
    if (byte < 255 && byte + 1 !== except) return byte + 1;
  }
  throw new Error('Random source did not produce a distinct nonzero fault byte.');
}

function publicFaultPair(
  key: Block,
  plaintext: Block,
  column: number,
  fault: number,
): WireValue {
  const pair = injectRound9MixColumnsFault(key, plaintext, column, FAULT_ROW, fault);
  return {
    column,
    row: FAULT_ROW,
    correct: pair.correct.slice(),
    faulty: pair.faulty.slice(),
  };
}

/**
 * Fresh AES-128 chosen-location DFA game. The browser retains the key and
 * nonzero fault values; the Python program receives only the declared model,
 * one known plaintext, and two correct/faulty pairs for each column.
 */
export function createDfaChallenge(
  platform: DfaChallengePlatform = webPlatform,
): StudentGame<Uint8Array> {
  const key = fresh(platform, 16);
  const plaintext = fresh(platform, 16);
  const heldout = fresh(platform, 16);
  const faultValues = Array.from({ length: 4 }, () => {
    const first = nonzeroFault(platform);
    return [first, nonzeroFault(platform, first)] as const;
  });
  const calls = [0, 0, 0, 0];

  return createBudgetedGame({
    budget: FAULT_BUDGET,
    publicLimit: 1,
    methods: {
      info: {
        counted: false,
        run(argument) {
          if (argument !== null) throw new TypeError('Call info(None).');
          return {
            plaintext: plaintext.slice(),
            fault_round: 9,
            fault_stage: 'before MixColumns',
            row: FAULT_ROW,
            columns: 4,
          };
        },
      },
      fault: {
        counted: true,
        run(argument) {
          if (typeof argument !== 'number' || !Number.isInteger(argument) || argument < 0 || argument > 3) {
            throw new TypeError('fault(column) expects one integer column from 0 through 3.');
          }
          const column = argument;
          const index = calls[column]!;
          if (index >= FAULT_CALLS_PER_COLUMN) {
            throw new RangeError(`Column ${column} allows exactly two fault calls.`);
          }
          calls[column] = index + 1;
          return publicFaultPair(key, plaintext, column, faultValues[column]![index]!);
        },
      },
    },
    parseResult(raw) {
      if (!(raw instanceof Uint8Array)) {
        throw new TypeError('recover(oracle) must return bytes, not text, a number or a list.');
      }
      return readBytes(raw, 'recover(oracle)', { exact: 16 });
    },
    judge(candidate) {
      if (calls.some((count) => count !== FAULT_CALLS_PER_COLUMN)) {
        return {
          won: false,
          title: 'Fault transcript incomplete',
          detail: 'Use exactly two well-located faulty ciphertexts for each of the four columns.',
          record: { calls: [...calls], heldout_match: false },
        };
      }
      const candidateCiphertext = cipher(heldout, expand(candidate).roundKeys);
      const realCiphertext = cipher(heldout, expand(key).roundKeys);
      const heldoutMatch = equal(candidateCiphertext, realCiphertext);
      const won = heldoutMatch && equal(candidate, key);
      return {
        won,
        title: won ? 'AES-128 master key recovered' : 'Candidate key rejected',
        detail: won
          ? 'The 16 returned bytes reproduce the hidden key and its encryption of a fresh held-out block.'
          : 'The returned bytes did not reproduce the sampled master key on the held-out verification.',
        record: { calls: [...calls], heldout_match: heldoutMatch },
      };
    },
  });
}
