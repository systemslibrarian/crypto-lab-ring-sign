import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { READING_DATA, readingSectionMarkup, withReading } from './reading';

const expected = [
  '10.1007/978-3-540-27800-9_28',
  '10.1007/3-540-45682-1_32',
  '10.17487/rfc9380',
] as const;

describe('Further reading data', () => {
  it('pins the selected DOI order, catalog IDs and Crossref check date', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => paper.doi)).toEqual(expected);
    expect(Object.values(READING_DATA.papers).map((paper) => paper.library)).toEqual(['EP2004-0027', 'CL15797', 'CL18903']);
    expect(Object.values(READING_DATA.papers).every((paper) => paper.checkedUtc === '2026-12-12')).toBe(true);
    const markup = readingSectionMarkup();
    for (const doi of expected) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
    }
  });

  it('names only real exhibit ids and keeps card-note prose free of decimal fractions', () => {
    expect(Object.keys(READING_DATA.exhibits)).toEqual(['ex1', 'ex2', 'ex5', 'challenge']);
    const source = readFileSync('src/main.ts', 'utf8');
    for (const id of ['ex1', 'ex2', 'ex5']) expect(source).toContain(`id="${id}"`);
    expect(readFileSync('src/student-challenge.ts', 'utf8')).toContain("section.id = 'challenge'");
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes?.join(' ')).not.toMatch(/\b\d+\.\d+\b/);
  });

  it('keeps the README primary DOI list synchronized', () => {
    const readme = readFileSync('README.md', 'utf8');
    for (const doi of expected) expect(readme).toContain(`doi:${doi}`);
  });
});
