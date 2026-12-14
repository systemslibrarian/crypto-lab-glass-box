import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup, withReading } from './reading.js';

const EXPECTED = [
  '10.1007/978-3-642-30904-5_9',
  '10.1007/978-3-662-53140-2_11',
  '10.1007/978-3-319-93387-0_6',
  'https://eprint.iacr.org/2013/455',
  '10.13154/tches.v2019.i2.225-255',
] as const;

describe('Glass Box Further reading data', () => {
  it('pins exactly the reviewed five-source set and registry check date', () => {
    const entries = Object.values(READING_DATA.papers);
    expect(entries.map((paper) => 'doi' in paper ? paper.doi : paper.url)).toEqual(EXPECTED);
    expect(entries.map((paper) => paper.library)).toEqual([
      'EP2013-0104', 'EP2015-0753', 'EP2018-0301', 'CL885', 'CL1752',
    ]);
    expect(entries.every((paper) => paper.checkedUtc === '2026-12-14')).toBe(true);
  });

  it('maps only to real page exhibits and keeps result notes free of decimal fractions', () => {
    const sources = [
      readFileSync(new URL('../index.html', import.meta.url), 'utf8'),
      readFileSync(new URL('./main.ts', import.meta.url), 'utf8'),
    ].join('\n');
    for (const [id, notes] of Object.entries(READING_DATA.exhibits)) {
      expect(sources).toContain(`'${id}'`);
      for (const note of notes) expect(note.why).not.toMatch(/\b\d+\.\d+\b/);
    }
  });

  it('renders visible DOI text from the shared renderer in exhibit order', () => {
    const markup = readingSectionMarkup();
    expect(markup).toContain('Further reading');
    let previous = -1;
    for (const value of EXPECTED) {
      const visible = value.startsWith('http') ? value : `doi:${value}`;
      const index = markup.indexOf(visible);
      expect(index).toBeGreaterThan(previous);
      previous = index;
    }
  });

  it('derives the Challenge note from the same data module', () => {
    const card = withReading('challenge', {
      construction: 'construction', game: 'game', budget: 'budget', predict: 'predict',
    });
    expect(card.notes).toHaveLength(1);
    expect(card.notes?.[0]).toContain('Ineffectiveness of Internal Encodings');
    expect(card.links?.[0]).toEqual({
      href: 'https://doi.org/10.1007/978-3-319-93387-0_6',
      label: 'Alpirez Bock et al. (2018), via its DOI',
    });
  });
});
