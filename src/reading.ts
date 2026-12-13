import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the catalog copies before these notes were
 * written. DOI metadata was verified with Crossref on 13 December 2026. */
export const READING_DATA = {
  papers: {
    fips197: {
      doi: '10.6028/NIST.FIPS.197-upd1',
      cite: 'National Institute of Standards and Technology (US), “Advanced Encryption Standard (AES),” FIPS 197 Update 1, 2023',
      short: 'NIST (2023)',
      library: 'CL11485',
      checkedUtc: '2026-12-13',
    },
    wideTrail: {
      doi: '10.1007/3-540-46035-7_7',
      cite: 'Joan Daemen and Vincent Rijmen, “AES and the Wide Trail Design Strategy,” Lecture Notes in Computer Science, 2002, pp. 108–109',
      short: 'Daemen and Rijmen (2002)',
      library: 'CL18852',
      checkedUtc: '2026-12-13',
    },
    dfa: {
      url: 'https://eprint.iacr.org/2010/440',
      cite: 'Christophe Giraud and Adrian Thillard, “Piret and Quisquater’s DFA on AES Revisited,” IACR Cryptology ePrint Archive, Report 2010/440, 2010',
      short: 'Giraud and Thillard (2010)',
      library: 'CL4297',
      checkedUtc: '2026-12-13',
    },
    sifa: {
      doi: '10.46586/tches.v2018.i3.547-572',
      cite: 'Christoph Dobraunig, Maria Eichlseder, Thomas Korak, Stefan Mangard, Florian Mendel and Robert Primas, “SIFA: Exploiting Ineffective Fault Inductions on Symmetric Cryptography,” IACR Transactions on Cryptographic Hardware and Embedded Systems, 2018, pp. 547–572',
      short: 'Dobraunig et al. (2018)',
      library: 'CL192',
      checkedUtc: '2026-12-13',
    },
    opcode: {
      doi: '10.46586/tches.v2025.i3.693-716',
      cite: 'Xue Gong, Xin Zhang, Qianmei Wu, Fan Zhang, Junge Xu, Qingni Shen and Zhi Zhang, “Practical Opcode-based Fault Attack on AES-NI,” IACR Transactions on Cryptographic Hardware and Embedded Systems, vol. 2025, no. 3, 2025, pp. 693–716',
      short: 'Gong et al. (2025)',
      library: 'CL1087',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    'act-1': [
      { paper: 'fips197', why: 'The standard defines the byte, state and finite-field conventions used throughout the arithmetic exhibit.' },
    ],
    'act-2': [
      { paper: 'fips197', why: 'Section 5 gives the S-box construction and tables against which this exhibit checks all entries.' },
    ],
    'act-3': [
      { paper: 'wideTrail', why: 'The paper explains the layer roles and the four-round active-S-box bound behind the exhibit’s structural trail check.' },
    ],
    'act-4': [
      { paper: 'fips197', why: 'The key-expansion section and its first appendix define the AES-128 schedule and published example.' },
    ],
    'act-5': [
      { paper: 'fips197', why: 'Sections 5 and 6 define the complete cipher and inverse-cipher transformations used by the trace and vectors.' },
      { paper: 'opcode', why: 'The specified opcode-fault model and platform assumptions explain why instruction support is not a universal fault-resistance claim.' },
    ],
    'act-8': [
      { paper: 'dfa', why: 'The basic chosen-location attack on pp. 3–5 supplies the last-round differential equations used by this recovery exhibit.' },
    ],
    'act-9': [
      { paper: 'sifa', why: 'The ineffective-fault model and AES experiments motivate the accepted-output selection mechanism and its stated limits.' },
    ],
    'act-10': [
      { paper: 'wideTrail', why: 'The design argument separates the bounded reduced-round trail exercise from a claim about full AES.' },
    ],
    challenge: [
      { paper: 'dfa', why: 'The Challenge implements the paper’s basic quartet filtering under a declared one-byte, chosen-location late-round fault model.' },
      { paper: 'fips197', why: 'Appendix A.1 supplies the schedule relation reversed after the last-round key is recovered.' },
    ],
  },
  labels: {
    'act-1': 'Act 1 — byte arithmetic',
    'act-2': 'Act 2 — S-box construction',
    'act-3': 'Act 3 — diffusion and trails',
    'act-4': 'Act 4 — key expansion',
    'act-5': 'Act 5 — whole cipher and implementation boundary',
    'act-8': 'Act 8 — differential fault recovery',
    'act-9': 'Act 9 — ineffective-fault selection',
    'act-10': 'Act 10 — reduced-round integral',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
