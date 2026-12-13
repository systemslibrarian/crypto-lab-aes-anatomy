import { describe, expect, it } from 'vitest';
import { readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments';
import { READING_DATA } from './reading';

const DOI_ORDER = [
  '10.6028/NIST.FIPS.197-upd1',
  '10.1007/3-540-46035-7_7',
  '10.46586/tches.v2018.i3.547-572',
  '10.46586/tches.v2025.i3.693-716',
] as const;
const EXHIBITS = new Set([...Array.from({ length: 10 }, (_, index) => `act-${index + 1}`), 'challenge']);

describe('Further reading data', () => {
  it('pins the five selected catalog papers and their verified identifiers', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => paper.library)).toEqual([
      'CL11485', 'CL18852', 'CL4297', 'CL192', 'CL1087',
    ]);
    expect(Object.values(READING_DATA.papers).flatMap((paper) => 'doi' in paper ? [paper.doi] : [])).toEqual(DOI_ORDER);
    expect(READING_DATA.papers.dfa.url).toBe('https://eprint.iacr.org/2010/440');
    expect(Object.values(READING_DATA.papers).every((paper) => paper.checkedUtc === '2026-12-13')).toBe(true);
  });

  it('maps every note to a real exhibit and keeps note prose free of decimal fractions', () => {
    for (const [id, notes] of Object.entries(READING_DATA.exhibits)) {
      expect(EXHIBITS.has(id), id).toBe(true);
      for (const note of notes) {
        expect(note.paper in READING_DATA.papers).toBe(true);
        expect(note.why).not.toMatch(/\b\d+\.\d+\b/);
      }
    }
  });

  it('renders first-use order with matching DOI text and official no-DOI label', () => {
    const markup = renderReadingSection(READING_DATA);
    const entries = readingEntries(READING_DATA);
    expect(entries.map(({ paper }) => paper.library)).toEqual(['CL11485', 'CL18852', 'CL4297', 'CL192', 'CL1087']);
    for (const doi of DOI_ORDER) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
    }
    expect(markup).toContain('href="https://eprint.iacr.org/2010/440"');
    expect(markup).toContain('>Official source (no DOI)</a>');
  });
});
