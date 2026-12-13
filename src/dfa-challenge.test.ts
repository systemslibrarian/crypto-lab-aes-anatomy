import { describe, expect, it, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import fixture from '../python/fixtures/dfa.json';
import { cipher } from './aes/cipher';
import { expand } from './aes/keyExpansion';
import { parseHex } from './aes/state';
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

async function referenceRecovery(game: ReturnType<typeof createDfaChallenge>): Promise<Uint8Array> {
  const info = await game.oracles.info!(null) as unknown as { row: number; columns: number };
  expect(info).toMatchObject({ row: 0, columns: 4 });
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
    await expect(incomplete.finish(new Uint8Array(16))).resolves.toMatchObject({ won: false, title: 'Fault transcript incomplete' });

    const complete = createDfaChallenge(scripted());
    await complete.oracles.info!(null);
    for (let column = 0; column < 4; column += 1) {
      await complete.oracles.fault!(column);
      await complete.oracles.fault!(column);
    }
    await expect(complete.finish(new Uint8Array(16))).resolves.toMatchObject({ won: false, title: 'Candidate key rejected' });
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
