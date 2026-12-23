import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { READING_LIST, withReading } from './reading';

const expected = [
  '10.1007/978-3-540-27800-9_28',
  '10.1007/3-540-45682-1_32',
  '10.17487/rfc9380',
  '10.1515/popets-2018-0025',
  '10.1109/csf.2019.00014',
  '10.1007/3-540-46416-6_22',
] as const;

/** The exhibits the reading notes name, with the element id of each on the page. */
const EXHIBIT_IDS: Readonly<Record<string, string>> = {
  'Exhibit 1 — The Ring': 'ex1',
  'Exhibit 2 — Linkability and Key Images': 'ex2',
  'Exhibit 3 — Ring Size vs Privacy': 'ex3',
  'Exhibit 4 — Group Signatures': 'ex4',
  'Exhibit 5 — Real World': 'ex5',
  Challenge: 'challenge',
};

describe('Further reading data', () => {
  it('pins the selected DOI order, catalog IDs and Crossref check date', () => {
    expect(READING_LIST.map((record) => record.doi)).toEqual(expected);
    expect(READING_LIST.map((record) => record.catalogId)).toEqual(['EP2004-0027', 'CL15797', 'CL18903', 'CL19980', 'EP2019-0186', 'CM530']);
    expect(READING_LIST.map((record) => record.checkedUtc)).toEqual([
      '2026-12-12',
      '2026-12-12',
      '2026-12-12',
      '2026-12-23',
      '2026-12-23',
      '2026-12-23',
    ]);
    const page = readFileSync('index.html', 'utf8');
    const markup = page.slice(
      page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
      page.indexOf('<!-- END GENERATED FURTHER READING -->'),
    );
    for (const doi of expected) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
    }
  });

  it('names only real exhibit ids and keeps card-note prose free of decimal fractions', () => {
    const named = READING_LIST.flatMap((record) => {
      const labels = record.label.split(', ');
      for (const label of labels) expect(record.note).toContain(`${label}: `);
      return labels;
    });
    expect([...new Set(named)].map((label) => EXHIBIT_IDS[label])).toEqual(['ex1', 'ex2', 'ex5', 'challenge', 'ex3', 'ex4']);
    const source = readFileSync('src/main.ts', 'utf8');
    for (const id of ['ex1', 'ex2', 'ex3', 'ex4', 'ex5']) expect(source).toContain(`id="${id}"`);
    expect(readFileSync('src/student-challenge.ts', 'utf8')).toContain("section.id = 'challenge'");
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes?.join(' ')).not.toMatch(/\b\d+\.\d+\b/);
    // The card's notes and links, word for word: they are cut from src/reading.json.
    expect(card.notes).toEqual([
      'Read: Joseph K. Liu, Victor K. Wei and Duncan S. Wong, “Linkable Spontaneous Anonymous Group Signature for Ad Hoc Groups,” Lecture Notes in Computer Science, 2004, pp. 325–335. Its definitions of signer ambiguity and linkability say what one signature hides and what two signatures by the same key show.',
      'Read: A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby and C. A. Wood, “Hashing to Elliptic Curves,” RFC 9380, 2023. Its hash_to_curve suite turns each public key P into the point Hp(P) that the key image uses.',
    ]);
    expect(card.links).toEqual([
      { href: 'https://doi.org/10.1007/978-3-540-27800-9_28', label: 'Liu, Wei and Wong (2004), via its DOI' },
      { href: 'https://doi.org/10.17487/rfc9380', label: 'Faz-Hernandez et al. (2023), via its DOI' },
    ]);
  });

  it('keeps the README primary DOI list synchronized', () => {
    const readme = readFileSync('README.md', 'utf8');
    for (const doi of expected) expect(readme).toContain(`doi:${doi}`);
  });
});
