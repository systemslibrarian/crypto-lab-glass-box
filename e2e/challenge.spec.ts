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
// The key idea removed: predict a bit of p XOR g instead of a bit of S(p XOR g).
const CONTROL = SOLUTION.replace('info["sbox"][plaintext ^ guess]', '(plaintext ^ guess)');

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
    const passScan = await new AxeBuilder({ page })
      .include('#challenge')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(passScan.violations).toEqual([]);

    expect(await runBatch(page, FIXED, 10)).toBe(0);
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(firstId);
    await expect(page.locator('#student-trial')).toContainText('Key not recovered');
  });

  test('the solution without the S-box in its prediction loses every game', async ({ page }) => {
    expect(CONTROL).not.toBe(SOLUTION);
    await page.goto('./#challenge');
    // Every guess gets the same score, so the control returns 16 zero bytes: a win needs the
    // all-zero key, probability 2^-128 per game.
    expect(await runBatch(page, CONTROL, 10)).toBe(0);
  });

  test('the card says where the leak is, who chose it, and asks before it tells', async ({ page }) => {
    await page.goto('./#challenge');
    const card = page.locator('#student-card');
    await expect(card).toContainText('The game used the key to choose them');
    await expect(card).toContainText('info() tells you which S-box bit to predict');
    await expect(card).toContainText('What success rate do you expect');
    await expect(page.locator('#challenge')).toContainText('(trace[i // 8] >> (i % 8)) & 1');
  });

  test('accepts lists, and refuses text, a second info() and a 257th trace with plain words', async ({ page }) => {
    await page.goto('./#challenge');
    expect(await runBatch(page, 'def recover(oracle) -> bytes:\n    oracle.trace([0] * 16)\n    return [0] * 16\n', 10)).toBe(0);
    await runForError(page, 'def recover(oracle) -> bytes:\n    return "00" * 16\n');
    await expect(page.locator('#student-state')).toContainText(
      'recover(oracle) must return bytes: the 16 key bytes, such as bytes(key). It returned text.',
    );
    await runForError(page, 'def recover(oracle) -> bytes:\n    oracle.trace(7)\n    return bytes(16)\n');
    await expect(page.locator('#student-state')).toContainText('oracle.trace(plaintext) needs 16 bytes, such as bytes([7]) * 16. It got a number.');
    await runForError(page, 'def recover(oracle) -> bytes:\n    oracle.info()\n    oracle.info()\n    return bytes(16)\n');
    await expect(page.locator('#student-state')).toContainText('Call oracle.info() at most once.');
    await runForError(
      page,
      'def recover(oracle) -> bytes:\n    for v in range(257):\n        try:\n            oracle.trace(bytes([v % 256]) * 16)\n        except Exception:\n            pass\n    return bytes(16)\n',
    );
    await expect(page.locator('#student-state')).toContainText('this game allows 256 oracle calls, and your program made call number 257');
  });

  test('names student failures and restarts cleanly after them', async ({ page }) => {
    await page.goto('./#challenge');
    await runForError(page, 'def recover(oracle) -> bytes:\n    raise RuntimeError("student marker")\n');
    await expect(page.locator('#student-state')).toContainText('student marker');
    // The error box is readable: light text on the dark tint.
    const errorScan = await new AxeBuilder({ page })
      .include('#challenge')
      .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
      .analyze();
    expect(errorScan.violations).toEqual([]);

    await runForError(page, 'def recover(oracle) -> bytes:\n    return "not bytes"\n');
    await expect(page.locator('#student-state')).toContainText('must return bytes');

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
