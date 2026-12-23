import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import fixture from '../python/fixtures/dfa.json';
import { cipher } from './aes/cipher';
import { expand } from './aes/keyExpansion';
import { equal, parseHex } from './aes/state';
import {
  installQuartet,
  intersectQuartets,
  invertAes128Round10Key,
  recoverRound10Quartets,
} from './attack/dfa';
import { createDfaChallenge, type DfaChallengePlatform } from './dfa-challenge';
import { injectRound9MixColumnsFault } from './dfa-fixture';
import { PYTHON_DFA_ATTACK, PYTHON_STARTER } from './student-challenge';

function scripted(): DfaChallengePlatform {
  const values = [
    fixture.key,
    fixture.plaintext,
    fixture.heldout,
    '00', '01', '00', '01', '00', '01', '00', '01',
  ].map((value) => Uint8Array.from(value.match(/../g)!.map((pair) => Number.parseInt(pair, 16))));
  return {
    randomBytes(length) {
      const next = values.shift();
      if (!next || next.length !== length) throw new Error('Unexpected deterministic random request.');
      return next;
    },
  };
}

async function referenceRecovery(game: ReturnType<typeof createDfaChallenge>, askInfo = true): Promise<Uint8Array> {
  if (askInfo) {
    const info = await game.oracles.info!(null) as unknown as { row: number; columns: number };
    expect(info).toMatchObject({ row: 0, columns: 4 });
  }
  const round10 = new Uint8Array(16);
  for (let column = 0; column < 4; column += 1) {
    const first = await game.oracles.fault!(column) as unknown as { correct: Uint8Array; faulty: Uint8Array };
    const second = await game.oracles.fault!(column) as unknown as { correct: Uint8Array; faulty: Uint8Array };
    const candidates = intersectQuartets(
      recoverRound10Quartets(first, column, 0),
      recoverRound10Quartets(second, column, 0),
    );
    expect(candidates).toHaveLength(1);
    installQuartet(round10, column, candidates[0]!);
  }
  return invertAes128Round10Key(round10);
}

/** Recovery for any fresh game. In a few games in a thousand one column keeps four quartets after both
 * pairs (its two fault bytes differ by a cube root of 1 in GF(2^8)), so every remaining key is
 * tested on the known plaintext and the correct ciphertext, as the worked solution does. */
async function recoverAnyGame(game: ReturnType<typeof createDfaChallenge>, plaintext: Uint8Array): Promise<Uint8Array> {
  const options: ReturnType<typeof intersectQuartets>[] = [];
  let correct: Uint8Array = new Uint8Array(16);
  for (let column = 0; column < 4; column += 1) {
    const first = await game.oracles.fault!(column) as unknown as { correct: Uint8Array; faulty: Uint8Array };
    const second = await game.oracles.fault!(column) as unknown as { correct: Uint8Array; faulty: Uint8Array };
    correct = first.correct;
    const candidates = intersectQuartets(recoverRound10Quartets(first, column, 0), recoverRound10Quartets(second, column, 0));
    expect(candidates.length).toBeGreaterThanOrEqual(1);
    options.push(candidates);
  }
  const round10 = new Uint8Array(16);
  const search = (column: number): Uint8Array | undefined => {
    if (column === 4) {
      const key = invertAes128Round10Key(round10);
      return equal(cipher(plaintext, expand(key).roundKeys), correct) ? key : undefined;
    }
    for (const quartet of options[column]!) {
      installQuartet(round10, column, quartet);
      const key = search(column + 1);
      if (key) return key;
    }
    return undefined;
  };
  const key = search(0);
  expect(key).toBeDefined();
  return key!;
}

describe('AES DFA Challenge game', () => {
  it('keeps the browser starter and solution identical to the downloadable kit', () => {
    expect(PYTHON_STARTER).toBe(readFileSync(new URL('../python/starters/recover.py', import.meta.url), 'utf8'));
    const compact = (source: string): string => source.replace(/\n{2,}/g, '\n');
    expect(compact(PYTHON_DFA_ATTACK)).toBe(compact(readFileSync(new URL('../python/solutions/dfa_recover.py', import.meta.url), 'utf8')));
  });

  it('reproduces the independently pinned browser/Python fault fixture', () => {
    const key = parseHex(fixture.key, [32]);
    const plaintext = parseHex(fixture.plaintext, [32]);
    expect(cipher(plaintext, expand(key).roundKeys)).toEqual(parseHex(fixture.pairs[0]!.correct, [32]));
    for (const expected of fixture.pairs) {
      const pair = injectRound9MixColumnsFault(key, plaintext, expected.column, expected.row, expected.fault);
      expect(pair.correct).toEqual(parseHex(expected.correct, [32]));
      expect(pair.faulty).toEqual(parseHex(expected.faulty, [32]));
    }
  });

  it('recovers the exact master key and verifies it on a held-out block', async () => {
    const game = createDfaChallenge(scripted());
    const recovery = referenceRecovery(game);
    await expect(recovery).resolves.toEqual(parseHex(fixture.key, [32]));
    const recovered = await recovery;
    let parsed: Uint8Array | undefined;
    expect(() => { parsed = game.parseResult(recovered); }).not.toThrow();
    await expect(game.finish(parsed!)).resolves.toMatchObject({
      won: true,
      title: 'AES-128 master key recovered',
      detail: 'Your 16 bytes are the hidden key, and they encrypt a fresh held-out block to the same ciphertext.',
      record: { calls: [2, 2, 2, 2], heldout_match: true },
    });
  });

  it('rejects wrong result schemas and over-budget column calls by actual cause', async () => {
    const invalidColumn = createDfaChallenge(scripted());
    await expect(invalidColumn.oracles.fault!(4)).rejects.toThrow('integer column from 0 through 3');

    const game = createDfaChallenge(scripted());
    expect(() => game.parseResult('00')).toThrow('must return bytes');
    expect(() => game.parseResult(new Uint8Array(15))).toThrow('exactly 16 bytes');
    await game.oracles.fault!(0);
    await game.oracles.fault!(0);
    await expect(game.oracles.fault!(0)).rejects.toThrow('Column 0 allows exactly two fault calls');
    await expect(game.oracles.info!(null)).rejects.toThrow('This game has ended');
  });

  it('does not award an incomplete or random-key transcript', async () => {
    const incomplete = createDfaChallenge(scripted());
    await incomplete.oracles.info!(null);
    await expect(incomplete.finish(new Uint8Array(16))).resolves.toMatchObject({ won: false, title: 'Not all eight fault calls were made' });

    const complete = createDfaChallenge(scripted());
    await complete.oracles.info!(null);
    for (let column = 0; column < 4; column += 1) {
      await complete.oracles.fault!(column);
      await complete.oracles.fault!(column);
    }
    await expect(complete.finish(new Uint8Array(16))).resolves.toMatchObject({ won: false, title: 'Candidate key rejected' });
  });

  it('info and fault disclose only the public model and the ciphertext pair', async () => {
    const game = createDfaChallenge(scripted());
    const info = await game.oracles.info!(null) as unknown as Record<string, unknown>;
    expect(Object.keys(info).sort()).toEqual(['columns', 'fault_round', 'fault_stage', 'plaintext', 'row']);
    expect(info).toEqual({
      plaintext: parseHex(fixture.plaintext, [32]),
      fault_round: 9,
      fault_stage: 'before MixColumns',
      row: 0,
      columns: 4,
    });
    for (let column = 0; column < 4; column += 1) {
      for (const expected of fixture.pairs.filter((pair) => pair.column === column)) {
        const pair = await game.oracles.fault!(column) as unknown as Record<string, unknown>;
        expect(Object.keys(pair).sort()).toEqual(['column', 'correct', 'faulty', 'row']);
        expect(pair).toEqual({
          column,
          row: 0,
          correct: parseHex(expected.correct, [32]),
          faulty: parseHex(expected.faulty, [32]),
        });
      }
    }
  });

  it('an incomplete fault transcript loses even when the returned key is right', async () => {
    const key = parseHex(fixture.key, [32]);
    for (const calls of [0, 7]) {
      const game = createDfaChallenge(scripted());
      await game.oracles.info!(null);
      for (let made = 0; made < calls; made += 1) await game.oracles.fault!(made % 4);
      await expect(game.finish(game.parseResult(key.slice()))).resolves.toMatchObject({
        won: false,
        title: 'Not all eight fault calls were made',
        detail: 'Call oracle.fault(column) exactly twice for each of the four columns before you return.',
        record: { heldout_match: false },
      });
    }
  });

  it('controls lose: one pair without the intersection, or the round-10 key without the schedule reversal', async () => {
    const noIntersection = createDfaChallenge(scripted());
    const round10 = new Uint8Array(16);
    for (let column = 0; column < 4; column += 1) {
      const first = await noIntersection.oracles.fault!(column) as unknown as { correct: Uint8Array; faulty: Uint8Array };
      await noIntersection.oracles.fault!(column);
      const candidates = recoverRound10Quartets(first, column, 0);
      expect(candidates.length).toBeGreaterThan(1);
      installQuartet(round10, column, candidates[0]!);
    }
    await expect(noIntersection.finish(invertAes128Round10Key(round10))).resolves.toMatchObject({
      won: false,
      title: 'Candidate key rejected',
      detail: 'Your 16 bytes are not the hidden key.',
    });

    const noReversal = createDfaChallenge(scripted());
    const recovered = await referenceRecovery(noReversal);
    expect(recovered).toEqual(parseHex(fixture.key, [32]));
    await expect(noReversal.finish(expand(recovered).roundKeys[10]!.slice())).resolves.toMatchObject({
      won: false,
      title: 'Candidate key rejected',
    });
  });

  it('refuses misuse with the words the student sees', async () => {
    for (const bad of [true, '1', 1.5, -1, [0], null]) {
      const game = createDfaChallenge(scripted());
      await expect(game.oracles.fault!(bad)).rejects.toThrow('fault(column) expects one integer column from 0 through 3.');
    }
    const info = createDfaChallenge(scripted());
    await expect(info.oracles.info!(0)).rejects.toThrow('Call info(None).');
    const ninth = createDfaChallenge(scripted());
    for (let column = 0; column < 4; column += 1) {
      await ninth.oracles.fault!(column);
      await ninth.oracles.fault!(column);
    }
    await expect(ninth.oracles.fault!(0)).rejects.toThrow('Over budget: this game allows 8 oracle calls');
    const game = createDfaChallenge(scripted());
    expect(() => game.parseResult(Array.from({ length: 16 }, () => 0))).toThrow('must return bytes, not text, a number or a list.');
    expect(() => game.parseResult(new Uint8Array(17))).toThrow('Wrong length: recover(oracle) must be exactly 16 bytes');
  });

  it('wins a game whose column keeps four quartets after both pairs by testing each key on the plaintext', async () => {
    // Found by search: the two fault bytes of column 3 differ by a cube root of 1 in GF(2^8) (68 = 86 * 0xbc).
    const faults = [[152, 207], [25, 162], [228, 32], [86, 68]];
    const values = [
      '67b274c5052958b6bf2aa4b30045cd73', '68e17933e072ff0746be0016ebba1e83', '87a8a337f864255079d4d9c845877cdc',
    ].map((value) => parseHex(value, [32])).concat(faults.flat().map((fault) => Uint8Array.of(fault - 1)));
    const platform = (): DfaChallengePlatform => {
      const queue = values.map((value) => value.slice());
      return { randomBytes: (length) => { const next = queue.shift(); if (!next || next.length !== length) throw new Error('Unexpected random request.'); return next; } };
    };
    const probe = createDfaChallenge(platform());
    const counts: number[] = [];
    for (let column = 0; column < 4; column += 1) {
      const first = await probe.oracles.fault!(column) as unknown as { correct: Uint8Array; faulty: Uint8Array };
      const second = await probe.oracles.fault!(column) as unknown as { correct: Uint8Array; faulty: Uint8Array };
      counts.push(intersectQuartets(recoverRound10Quartets(first, column, 0), recoverRound10Quartets(second, column, 0)).length);
    }
    expect(counts).toEqual([1, 1, 1, 4]);
    const game = createDfaChallenge(platform());
    const info = await game.oracles.info!(null) as unknown as { plaintext: Uint8Array };
    const key = await recoverAnyGame(game, info.plaintext);
    expect(key).toEqual(values[0]);
    await expect(game.finish(key)).resolves.toMatchObject({ won: true, record: { calls: [2, 2, 2, 2], heldout_match: true } });
  });

  it('draws a fresh key, plaintext and fault bytes with crypto randomness in every default game', async () => {
    const spy = vi.spyOn(crypto, 'getRandomValues');
    const keys: string[] = [];
    const plaintexts: string[] = [];
    for (let trial = 0; trial < 2; trial += 1) {
      const before = spy.mock.calls.length;
      const game = createDfaChallenge();
      expect(spy.mock.calls.length - before).toBeGreaterThanOrEqual(11);
      const info = await game.oracles.info!(null) as unknown as { plaintext: Uint8Array };
      plaintexts.push(Array.from(info.plaintext).join(','));
      const key = await recoverAnyGame(game, info.plaintext);
      keys.push(Array.from(key).join(','));
      await expect(game.finish(key)).resolves.toMatchObject({ won: true });
    }
    spy.mockRestore();
    expect(keys[0]).not.toBe(keys[1]);
    expect(plaintexts[0]).not.toBe(plaintexts[1]);
  });

  it('samples separate key, plaintext, held-out and distinct nonzero fault values', async () => {
    const values = [
      new Uint8Array(16).fill(1),
      new Uint8Array(16).fill(2),
      new Uint8Array(16).fill(3),
      Uint8Array.of(0), Uint8Array.of(0), Uint8Array.of(1),
      Uint8Array.of(0), Uint8Array.of(1),
      Uint8Array.of(0), Uint8Array.of(1),
      Uint8Array.of(0), Uint8Array.of(1),
    ];
    const randomBytes = vi.fn((length: number) => {
      const next = values.shift();
      if (!next || next.length !== length) throw new Error('Unexpected deterministic random request.');
      return next;
    });
    const game = createDfaChallenge({ randomBytes });
    const lengths = randomBytes.mock.calls.map(([length]) => length);
    expect(lengths.slice(0, 3)).toEqual([16, 16, 16]);
    expect(lengths.slice(3)).toEqual(new Array(9).fill(1));
    await game.oracles.info!(null);
    await expect(game.oracles.info!(null)).rejects.toThrow('at most 1 calls');
  });
});
