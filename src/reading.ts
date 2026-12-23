import {
  withReadingNotes,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list, which
 * scripts/reading-sync.mjs (npm run reading:write) writes into index.html and
 * README.md. Relevant sections were read before its notes were written. DOI
 * metadata was checked against Crossref on 12 December 2026. */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The two sources the Challenge card also cites, under the short names its links show. */
const CARD_SOURCES = {
  '10.1007/978-3-540-27800-9_28': 'Liu, Wei and Wong (2004)',
  '10.17487/rfc9380': 'Faz-Hernandez et al. (2023)',
} as const;

/** The card's own sentence closes that source's Further reading note, after this heading. */
const CARD_HEADING = 'Challenge: ';

const cardSource = ([doi, short]: [string, string]): { paper: ReadingPaper; why: string } => {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  const start = record?.note.lastIndexOf(CARD_HEADING) ?? -1;
  if (!record || start < 0) throw new Error(`The Challenge card cites ${doi}, but src/reading.json has no Challenge note for it.`);
  return {
    paper: { doi, short, cite: record.citation.replace(/\.$/, ''), library: record.catalogId, checkedUtc: record.checkedUtc },
    why: record.note.slice(start + CARD_HEADING.length),
  };
};

export function withReading(id: 'challenge', card: StudentExerciseCard): StudentExerciseCard {
  const sources = Object.entries(CARD_SOURCES).map(cardSource);
  return withReadingNotes(
    {
      papers: Object.fromEntries(sources.map(({ paper }) => [paper.library, paper])),
      exhibits: { [id]: sources.map(({ paper, why }) => ({ paper: paper.library, why })) },
      labels: {},
    },
    id,
    card,
  );
}
