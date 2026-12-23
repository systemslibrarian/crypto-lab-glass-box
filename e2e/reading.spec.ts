import { expect, test } from '@playwright/test';

const EXPECTED = [
  'https://doi.org/10.1007/3-540-36492-7_17',
  'https://doi.org/10.1007/978-3-642-30904-5_9',
  'https://doi.org/10.1007/978-3-662-53140-2_11',
  'https://doi.org/10.1007/978-3-319-93387-0_6',
  'https://doi.org/10.1007/978-3-540-30564-4_16',
  'https://doi.org/10.1007/978-3-662-43414-7_14',
  'https://doi.org/10.13154/tches.v2019.i2.225-255',
] as const;

test('Further reading is initially visible outside main with exactly seven pinned sources', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(section.locator('li')).toHaveCount(7);
  expect(await section.locator('li > a').evaluateAll(
    (links) => links.map((link) => (link as HTMLAnchorElement).href),
  )).toEqual(EXPECTED);
  for (const link of await section.locator('a[href^="https://doi.org/"]').all()) {
    const href = await link.getAttribute('href');
    await expect(link).toHaveText(`doi:${href!.replace('https://doi.org/', '')}`);
  }
});
