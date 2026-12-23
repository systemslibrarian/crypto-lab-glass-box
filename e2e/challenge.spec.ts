import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(
  new URL('../python/solutions/difference_of_means.py', import.meta.url),
  'utf8',
);
const FIXED = `def recover(oracle) -> bytes:
    oracle.info()
    return bytes([0x42] * 16)
`;

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', {
    timeout: 300_000,
  });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function runForError(page: Page, source: string): Promise<void> {
  const previousId = await page.locator('#student-state').getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-run').click();
  if (previousId) {
    await expect(page.locator('#student-state')).not.toHaveAttribute('data-run-id', previousId, {
      timeout: 300_000,
    });
  }
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', {
    timeout: 300_000,
  });
}

test.describe('Python Glass Box DCA recovery Challenge', () => {
  test('uses the shared panel, exact callout, strict contract and lazy runtime', async ({ page }) => {
    const pyodideRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pyodideRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await expect(page.locator('main #challenge')).toHaveCount(0);
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Advanced');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('#act-nav a').last()).toHaveAccessibleName('Challenge');
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'glass-box-python-kit.zip');
    await expect(page.locator('#challenge')).toContainText('256');
    await expect(page.locator('#challenge')).toContainText('2⁻¹²⁸');
    expect(pyodideRequests).toEqual([]);
  });

  for (const legacy of ['student-adversary', 'attack-challenge']) {
    test(`redirects the legacy #${legacy} link to the Challenge`, async ({ page }) => {
      await page.goto(`./#${legacy}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge')).toBeInViewport();
    });
  }

  test('recovers every fresh key and rejects a fixed-key control', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const firstId = await page.locator('#student-state').getAttribute('data-run-id');
    await expect(page.locator('#student-stat-explanation')).toContainText('2⁻¹²⁸');

    expect(await runBatch(page, FIXED, 10)).toBe(0);
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(firstId);
  });

  test('names student failures and restarts cleanly after them', async ({ page }) => {
    await page.goto('./#challenge');
    await runForError(page, 'def recover(oracle) -> bytes:\n    raise RuntimeError("student marker")\n');
    await expect(page.locator('#student-state')).toContainText('student marker');

    await runForError(page, 'def recover(oracle) -> bytes:\n    return "not bytes"\n');
    await expect(page.locator('#student-state')).toContainText('must be a byte array');

    await runForError(page, 'def recover(oracle) -> bytes:\n    while True:\n        pass\n');
    await expect(page.locator('#student-state')).toContainText(/time limit|timed out/i);
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
  });

  for (const width of [1280, 380, 280]) {
    test(`has no Challenge or reading axe violations at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('./#challenge');
      const results = await new AxeBuilder({ page })
        .include('#challenge')
        .include('#further-reading')
        .analyze();
      expect(results.violations).toEqual([]);
    });
  }
});
