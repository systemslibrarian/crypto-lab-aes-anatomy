import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list. That list is
 * written into index.html and README.md by scripts/reading-sync.mjs
 * (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly catalogId: string | null;
  readonly checkedUtc: string;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The entries the Challenge card cites, in card order, with the short name each
 * card link shows. */
const CHALLENGE_SOURCES = {
  dfa: { key: 'https://eprint.iacr.org/2010/440', short: 'Giraud and Thillard (2010)' },
  fips197: { key: '10.6028/NIST.FIPS.197-upd1', short: 'NIST (2023)' },
} as const;
const CHALLENGE_PART = 'Challenge: ';

function challengeEntry({ key, short }: { readonly key: string; readonly short: string }): {
  paper: ReadingPaper;
  why: string;
} {
  const record = READING_LIST.find((entry) => (entry.doi ?? entry.officialSource) === key);
  const at = record?.note.lastIndexOf(CHALLENGE_PART) ?? -1;
  if (!record || at < 0) throw new Error(`The Challenge cites ${key}; src/reading.json must list it with a "Challenge:" note.`);
  return {
    paper: {
      ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
      cite: record.citation.replace(/\.$/, ''),
      short,
      library: record.catalogId ?? key,
      checkedUtc: record.checkedUtc,
    },
    why: record.note.slice(at + CHALLENGE_PART.length),
  };
}

const dfa = challengeEntry(CHALLENGE_SOURCES.dfa);
const fips197 = challengeEntry(CHALLENGE_SOURCES.fips197);
const CHALLENGE_READING: ReadingData = {
  papers: { dfa: dfa.paper, fips197: fips197.paper },
  exhibits: { challenge: [{ paper: 'dfa', why: dfa.why }, { paper: 'fips197', why: fips197.why }] },
  labels: {},
};

export function withReading(id: 'challenge', card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(CHALLENGE_READING, id, card);
}
