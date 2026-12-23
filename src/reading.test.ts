import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { EXHIBIT_NOTES, READING_LIST, withReading } from './reading.js';

const EXPECTED = [
  '10.1007/3-540-36492-7_17',
  '10.1007/978-3-642-30904-5_9',
  '10.1007/978-3-662-53140-2_11',
  '10.1007/978-3-319-93387-0_6',
  '10.1007/978-3-540-30564-4_16',
  '10.1007/978-3-662-43414-7_14',
  '10.13154/tches.v2019.i2.225-255',
] as const;

describe('Glass Box Further reading data', () => {
  it('pins exactly the reviewed seven-source set and each registry check date', () => {
    expect(READING_LIST.map((paper) => paper.doi ?? paper.officialSource)).toEqual(EXPECTED);
    expect(READING_LIST.map((paper) => paper.catalogId)).toEqual([
      'CM885', 'EP2013-0104', 'EP2015-0753', 'EP2018-0301', 'CL29716', 'CL20823', 'CL1752',
    ]);
    expect(READING_LIST.map((paper) => paper.checkedUtc)).toEqual([
      '2026-12-23', '2026-12-14', '2026-12-14', '2026-12-14', '2026-12-23', '2026-12-23', '2026-12-14',
    ]);
  });

  it('maps only to real page exhibits and keeps result notes free of decimal fractions', () => {
    const sources = [
      readFileSync(new URL('../index.html', import.meta.url), 'utf8'),
      readFileSync(new URL('./main.ts', import.meta.url), 'utf8'),
    ].join('\n');
    for (const id of Object.keys(EXHIBIT_NOTES)) expect(sources).toContain(`'${id}'`);
    for (const paper of READING_LIST) {
      expect(paper.note).not.toMatch(/\b\d+\.\d+\b/);
      // Every label names an act the page really has, or the Challenge.
      const act = /^Act (\d)\b/.exec(paper.label);
      if (act) expect(sources).toContain(`'Act ${act[1]}'`);
      else expect(paper.label).toBe('Challenge');
    }
  });

  it('writes visible DOI text into the page and the README in reading order', () => {
    for (const file of ['../index.html', '../README.md']) {
      const text = readFileSync(new URL(file, import.meta.url), 'utf8');
      const start = text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->');
      const block = text.slice(start, text.indexOf('<!-- END GENERATED FURTHER READING -->'));
      expect(start).toBeGreaterThan(-1);
      if (file.endsWith('.html')) expect(block).toContain('Further reading');
      let previous = -1;
      for (const value of EXPECTED) {
        const index = block.indexOf(`doi:${value}`);
        expect(index).toBeGreaterThan(previous);
        previous = index;
      }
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
