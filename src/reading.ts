import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** The exact five-source review set. DOI and official-record metadata were
 * rechecked on 14 December 2026; no sixth source is rendered or implied. */
export const READING_DATA = {
  papers: {
    muir: {
      doi: '10.1007/978-3-642-30904-5_9',
      cite: 'James A. Muir, “A Tutorial on White-Box AES,” Mathematics in Industry, 2012, pp. 209–229',
      short: 'Muir (2012)',
      library: 'EP2013-0104',
      checkedUtc: '2026-12-14',
    },
    bos: {
      doi: '10.1007/978-3-662-53140-2_11',
      cite: 'Joppe W. Bos, Charles Hubain, Wil Michiels and Philippe Teuwen, “Differential Computation Analysis: Hiding Your White-Box Designs is Not Enough,” Lecture Notes in Computer Science, 2016, pp. 215–236',
      short: 'Bos et al. (2016)',
      library: 'EP2015-0753',
      checkedUtc: '2026-12-14',
    },
    internalEncodings: {
      doi: '10.1007/978-3-319-93387-0_6',
      cite: 'Estuardo Alpirez Bock, Chris Brzuska, Wil Michiels and Alexander Treff, “On the Ineffectiveness of Internal Encodings — Revisiting the DCA Attack on White-Box Cryptography,” Lecture Notes in Computer Science, 2018, pp. 103–120',
      short: 'Alpirez Bock et al. (2018)',
      library: 'EP2018-0301',
      checkedUtc: '2026-12-14',
    },
    algebraic: {
      url: 'https://eprint.iacr.org/2013/455',
      cite: 'Thomas Lepoint, Matthieu Rivain, Yoni De Mulder, Peter Roelse and Bart Preneel, “Another Nail in the Coffin of White-Box AES Implementations,” IACR ePrint 2013/455, 2013',
      short: 'Lepoint et al. (2013), official ePrint; no DOI',
      library: 'CL885',
      checkedUtc: '2026-12-14',
    },
    widerDca: {
      doi: '10.13154/tches.v2019.i2.225-255',
      cite: 'Matthieu Rivain and Junwei Wang, “Analysis and Improvement of Differential Computation Attacks against Internally-Encoded White-Box Implementations,” IACR Transactions on Cryptographic Hardware and Embedded Systems 2019(2), pp. 225–255',
      short: 'Rivain and Wang (2019)',
      library: 'CL1752',
      checkedUtc: '2026-12-14',
    },
  },
  exhibits: {
    'act-build': [
      { paper: 'muir', why: 'The tutorial supplies the Chow-style table families, mixing bijections and internal-encoding structure built by this exhibit.' },
    ],
    'act-dca': [
      { paper: 'bos', why: 'The live attack applies the paper’s difference-of-means method to table-output software traces instead of physical power traces.' },
    ],
    challenge: [
      { paper: 'internalEncodings', why: 'The challenge resamples internal encodings and declares one eligible first-round target per byte rather than claiming every encoding exposes every simple target.' },
    ],
    'act-bge': [
      { paper: 'algebraic', why: 'The browser implements only the encoding-recovery step and keeps the paper’s full algebraic key-recovery route outside its measured claim.' },
    ],
    'act-after': [
      { paper: 'widerDca', why: 'The later analysis prevents the false conclusion that encodings wider than four bits are generally safe from the DCA family.' },
    ],
  },
  labels: {
    'act-build': 'Act 2 — Chow-style tables',
    'act-dca': 'Act 4 — differential computation analysis',
    challenge: 'Challenge',
    'act-bge': 'Act 6 — algebraic table attack',
    'act-after': 'Act 7 — attack boundary',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, {
    exhibitOrder: ['act-build', 'act-dca', 'challenge', 'act-bge', 'act-after'],
  });
}
