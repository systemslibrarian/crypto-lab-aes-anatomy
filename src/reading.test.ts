import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { READING_LIST, withReading } from './reading';
import related from './related.json';

const DOI_ORDER = [
  '10.6028/NIST.FIPS.197-upd1',
  '10.1007/10721064_26',
  '10.1007/3-540-46035-7_7',
  '10.1007/978-3-540-45238-6_7',
  '10.46586/tches.v2018.i3.547-572',
  '10.1007/3-540-45661-9_9',
  '10.46586/tches.v2025.i3.693-716',
] as const;
const EXHIBITS = new Set([...Array.from({ length: 10 }, (_, index) => `Act ${index + 1}`), 'Challenge']);
/** The exhibits each entry names in its label; its note must explain each one. */
const EXHIBITS_BY_LABEL: Readonly<Record<string, readonly string[]>> = {
  'Acts 1, 2, 4, 5 and Challenge': ['Act 1', 'Act 2', 'Act 4', 'Act 5', 'Challenge'],
  'Act 5 original cipher': ['Act 5'],
  'Acts 3 and 10': ['Act 3', 'Act 10'],
  'Act 8 and Challenge original attack': ['Act 8', 'Challenge'],
  'Act 8 and Challenge': ['Act 8', 'Challenge'],
  'Act 9': ['Act 9'],
  'Act 10 integral attacks': ['Act 10'],
  'Act 5 implementation boundary': ['Act 5'],
  'Secondary explanation': [],
};

/** The generated Further reading block of a file, between its two markers. */
function generatedBlock(file: string): string {
  const text = readFileSync(resolve(file), 'utf8');
  const start = text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->');
  const end = text.indexOf('<!-- END GENERATED FURTHER READING -->');
  expect(start, file).toBeGreaterThan(-1);
  expect(end, file).toBeGreaterThan(start);
  return text.slice(start, end);
}

describe('Further reading data', () => {
  it('pins the eight selected catalog papers and their verified identifiers', () => {
    const papers = READING_LIST.filter((entry) => entry.catalogId !== null);
    expect(papers.map((paper) => paper.catalogId)).toEqual([
      'CL11485', 'CL30016', 'CL18852', 'CL14446', 'CL4297', 'CL192', 'CL14323', 'CL1087',
    ]);
    expect(papers.flatMap((paper) => (paper.doi ? [paper.doi] : []))).toEqual(DOI_ORDER);
    expect(papers.find((paper) => paper.catalogId === 'CL4297')!.officialSource).toBe('https://eprint.iacr.org/2010/440');
    expect(papers.map((paper) => paper.checkedUtc)).toEqual([
      '2026-12-13', '2026-12-23', '2026-12-13', '2026-12-23', '2026-12-13', '2026-12-13', '2026-12-23', '2026-12-13',
    ]);
    // The one entry from outside the catalog is the secondary explanation, last in the list.
    expect(READING_LIST).toHaveLength(9);
    expect(READING_LIST[8]!.officialSource).toBe('https://ceoeconomy.com/article/aes-sha-symmetric-encryption-hashing-explained-quantum-grover');
    expect(related.map((lab) => lab.id)).toEqual([
      'aes-modes', 'sleeve-check', 'biham-lens', 'matsui-line', 'glass-box', 'power-trace',
    ]);
  });

  it('maps every note to a real exhibit and keeps note prose free of decimal fractions', () => {
    for (const entry of READING_LIST) {
      const exhibits = EXHIBITS_BY_LABEL[entry.label];
      expect(exhibits, entry.label).toBeDefined();
      // Each part of a note opens with its exhibit: "Act 8 — title: …" or "Challenge: …".
      const named = [...entry.note.matchAll(/(?:^|\. )(Act \d+|Challenge)(?: — [^:.]+)?: /g)].map((match) => match[1]);
      expect(named, entry.label).toEqual(exhibits);
      for (const id of named) expect(EXHIBITS.has(id!), id).toBe(true);
      expect(entry.note).not.toMatch(/\b\d+\.\d+\b/);
    }
    // The Challenge card repeats its two sources from the same records.
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes).toEqual([
      'Read: Christophe Giraud and Adrian Thillard, “Piret and Quisquater’s DFA on AES Revisited,” IACR Cryptology ePrint Archive, Report 2010/440, 2010. The Challenge implements the paper’s basic quartet filtering under a declared one-byte, chosen-location late-round fault model.',
      'Read: National Institute of Standards and Technology (US), “Advanced Encryption Standard (AES),” FIPS 197 Update 1, 2023. Appendix A.1 supplies the schedule relation reversed after the last-round key is recovered.',
    ]);
    expect(card.links).toEqual([
      { href: 'https://eprint.iacr.org/2010/440', label: 'Giraud and Thillard (2010), official source (no DOI)' },
      { href: 'https://doi.org/10.6028/NIST.FIPS.197-upd1', label: 'NIST (2023), via its DOI' },
    ]);
  });

  it('renders first-use order with matching DOI text and official no-DOI label', () => {
    const markup = generatedBlock('index.html');
    const readme = generatedBlock('README.md');
    for (const [block, urls] of [
      [markup, [...markup.matchAll(/href="([^"]+)"/g)].map((match) => match[1])],
      [readme, [...readme.matchAll(/\]\((https:[^)]+)\)/g)].map((match) => match[1])],
    ] as const) {
      expect(urls).toEqual(READING_LIST.map((entry) => (entry.doi ? `https://doi.org/${entry.doi}` : entry.officialSource)));
      expect(block).toContain('Official source (no DOI)');
    }
    for (const doi of DOI_ORDER) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
      expect(readme).toContain(`[doi:${doi}](https://doi.org/${doi})`);
    }
    expect(markup).toContain('href="https://eprint.iacr.org/2010/440"');
    expect(markup).toContain('>Official source (no DOI)</a>');
  });
});
