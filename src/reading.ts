import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read before these notes were written. DOI metadata
 * was checked against Crossref on 12 December 2026. */
export const READING_DATA = {
  papers: {
    lsag: {
      doi: '10.1007/978-3-540-27800-9_28',
      cite: 'Joseph K. Liu, Victor K. Wei and Duncan S. Wong, “Linkable Spontaneous Anonymous Group Signature for Ad Hoc Groups,” Lecture Notes in Computer Science, 2004, pp. 325–335',
      short: 'Liu, Wei and Wong (2004)',
      library: 'EP2004-0027',
      checkedUtc: '2026-12-12',
    },
    rst: {
      doi: '10.1007/3-540-45682-1_32',
      cite: 'Ronald L. Rivest, Adi Shamir and Yael Tauman, “How to Leak a Secret,” Lecture Notes in Computer Science, 2001, pp. 552–565',
      short: 'Rivest, Shamir and Tauman (2001)',
      library: 'CL15797',
      checkedUtc: '2026-12-12',
    },
    rfc9380: {
      doi: '10.17487/rfc9380',
      cite: 'A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby and C. A. Wood, “Hashing to Elliptic Curves,” RFC 9380, 2023',
      short: 'Faz-Hernandez et al. (2023)',
      library: 'CL18903',
      checkedUtc: '2026-12-12',
    },
  },
  exhibits: {
    ex1: [
      { paper: 'lsag', why: 'Sections 4.1–4.3 define the linked challenge chain and its computational signer-ambiguity claim under the paper’s stated model.' },
      { paper: 'rst', why: 'Sections 1 and 2.1 introduce ring signatures and the original unconditional signer-ambiguity contrast used by the explainer.' },
      { paper: 'rfc9380', why: 'Sections 3, 7 and 8.5 specify the hash-to-curve suite behind this lab’s public-key-to-point map.' },
    ],
    ex2: [
      { paper: 'lsag', why: 'Section 4.1 defines the linkability tag and explains why repeated use can be detected without publishing a signer index.' },
    ],
    ex5: [
      { paper: 'rst', why: 'The original construction supplies the historical ring-signature baseline used in the real-world comparison.' },
      { paper: 'lsag', why: 'The linked construction supplies the conditional security boundary for the LSAG-family comparison.' },
    ],
    challenge: [
      { paper: 'lsag', why: 'Use the signer-ambiguity and linkability definitions to separate the single-transcript half baseline from exact cross-signature key-image linking.' },
      { paper: 'rfc9380', why: 'Use the suite definition to understand how each public key is mapped before its per-key image is computed.' },
    ],
  },
  labels: {
    ex1: 'Exhibit 1 — The Ring',
    ex2: 'Exhibit 2 — Linkability and Key Images',
    ex5: 'Exhibit 5 — Real World',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
