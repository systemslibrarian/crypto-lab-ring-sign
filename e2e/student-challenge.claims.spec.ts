import { expect, test, type Page } from '@playwright/test';
import { boot, NARROW, scan } from './gate';

// The same text as LINKED_SOLUTION in src/student-challenge.ts and python/solutions/linked.py.
const LINKED_SOLUTION = `def adversary(oracle) -> int:
    pair = oracle.pair()
    reference = pair["reference"]
    challenge = pair["challenge"]
    # The key image I = x * Hp(P) depends only on the signer's key pair.
    # A new message and new random numbers change c0 and the responses, not I.
    # Same key image: the same key signed both (b = 0). Different: M2 signed (b = 1).
    return 0 if reference["keyImageHex"] == challenge["keyImageHex"] else 1
`;

async function enter(page: Page): Promise<void> {
  await boot(page, 'dark');
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#student-code')).toBeVisible();
}

async function select(page: Page, id: string): Promise<void> {
  await page.locator('#student-exercise').selectOption(id);
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}

async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python Challenge', () => {
  test.describe.configure({ mode: 'serial' });
  test.setTimeout(300_000);

  test('standard identity, order, lazy runtime and legacy links remain exact', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pythonRequests.push(request.url());
    });
    await boot(page, 'dark');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Distinguish');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def adversary\(oracle\) -> int:/);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
      nodes.map((node) => (node as HTMLElement).dataset.challengePart),
    )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'ring-sign-python-kit.zip');
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#student-code')).toBeVisible();
    }
    expect(pythonRequests).toEqual([]);
  });

  test('linked worked program is exact while one transcript stays at the fair baseline', async ({ page }) => {
    await enter(page);
    await select(page, 'linked');
    await loadWorked(page);
    await expect(page.locator('#student-code')).toHaveValue(LINKED_SOLUTION);
    expect(await runBatch(page, 20)).toBe(20);
    await expect(page.locator('#student-success')).toHaveAttribute('data-value', '1');

    await select(page, 'single');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
    const baselineWins = await runBatch(page, 100);
    expect(baselineWins).toBeGreaterThan(29);
    expect(baselineWins).toBeLessThan(71);
  });

  test('the control without the key-image idea guesses 1 in every game and wins only the b = 1 games', async ({ page }) => {
    await enter(page);
    await select(page, 'linked');
    const control = LINKED_SOLUTION.replaceAll('["keyImageHex"]', '["c0Hex"]');
    expect(control).not.toBe(LINKED_SOLUTION);
    await page.locator('#student-code').fill(control);
    const wins = await runBatch(page, 20);
    // c0 is new in every signature, so the control always answers 1. It can win all 20 games
    // only if the fair coin gave b = 1 twenty times (probability 2^-20).
    await expect(page.locator('#student-bit0-guess0')).toHaveText('0');
    await expect(page.locator('#student-bit1-guess0')).toHaveText('0');
    expect(wins).toBe(Number(await page.locator('#student-bit1-guess1').textContent()));
    expect(wins).toBeLessThan(20);
  });

  test('page conversions and refusals are the ones the kit uses', async ({ page }) => {
    await enter(page);
    await select(page, 'linked');
    for (const source of [
      'def adversary(oracle) -> int:\n    p = oracle.pair()\n    return p["reference"]["keyImageHex"] != p["challenge"]["keyImageHex"]\n',
      'def adversary(oracle) -> int:\n    p = oracle.pair(None)\n    return 0 if p["reference"]["keyImageHex"] == p["challenge"]["keyImageHex"] else 1\n',
      'def adversary(oracle) -> int:\n    p = oracle.pair([])\n    return 0 if p["reference"]["keyImageHex"] == p["challenge"]["keyImageHex"] else 1\n',
    ]) {
      await page.locator('#student-code').fill(source);
      expect(await runBatch(page, 10)).toBe(10);
    }
    for (const [exercise, source, message] of [
      ['linked', 'def adversary(oracle) -> int:\n    p = oracle.pair()\n    try:\n        oracle.pair()\n    except Exception:\n        pass\n    return 0\n', 'pair may be called once'],
      ['single', 'def adversary(oracle) -> int:\n    oracle.signature(1)\n    return 0\n', 'signature takes no argument'],
    ] as const) {
      await select(page, exercise);
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
  });

  test('import js reaches only the sandboxed Python worker, not the page', async ({ page }) => {
    await enter(page);
    await select(page, 'single');
    await page.locator('#student-code').fill([
      'import js',
      'def adversary(oracle) -> int:',
      '    oracle.signature()',
      `    print(js.eval("[typeof document, typeof parent, typeof localStorage, String(self.origin)].join(' ')"))`,
      '    return 0',
      '',
    ].join('\n'));
    await runBatch(page, 10);
    await expect(page.locator('#student-output')).toHaveText('undefined undefined undefined null');
  });

  test('using an exhibit keeps the program and a running batch, and does not jump to the Challenge', async ({ page }) => {
    await boot(page, 'dark');
    await page.goto('#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    await select(page, 'linked');
    await page.locator('#student-code').fill(LINKED_SOLUTION);
    await page.locator('#student-trials').fill('20');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', /running|complete/);
    const challenge = await page.locator('#challenge').elementHandle();
    // render() rebuilds every exhibit; the Challenge must be the same element afterwards.
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.locator('#ex1-run').click();
    // The walk animation renders the page again for every ring member.
    await expect(page.locator('.chain-badge')).toBeVisible({ timeout: 20_000 });
    await expect(page.locator('#ex1-run')).toBeEnabled({ timeout: 20_000 });
    const challengeTop = await page.locator('#challenge').evaluate((node) => node.getBoundingClientRect().top + window.scrollY);
    expect(await page.evaluate(() => window.scrollY)).toBeLessThan(challengeTop - 900);
    expect(await challenge!.evaluate((node) => node.isConnected && node === document.getElementById('challenge'))).toBe(true);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    await expect(page.locator('#student-completed')).toHaveText('20');
    await expect(page.locator('#student-wins')).toHaveText('20');
    await expect(page.locator('#student-code')).toHaveValue(LINKED_SOLUTION);
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicates are ignored', async ({ page }) => {
    await enter(page);
    await select(page, 'linked');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    const second = await page.locator('#student-state').getAttribute('data-run-id');
    expect(second).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 1\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('fail-closed errors identify wrong types, oracle refusal, exception, timeout and oversized sharing', async ({ page }) => {
    await enter(page);
    await select(page, 'linked');
    for (const [source, message] of [
      ['def adversary(oracle) -> int:\n    return 2\n', 'must return the number 0 or 1'],
      ['def adversary(oracle) -> int:\n    oracle.pair()\n    oracle.pair()\n    return 0\n', 'pair may be called once'],
      ["def adversary(oracle) -> int:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
    await runBatch(page, 10);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef adversary(oracle) -> int:\n    return 0\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await select(page, 'linked');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'ring-sign-python-kit.zip');
    await page.unroute('**/pyodide/**');
    await runBatch(page, 10);
  });

  test('Share my solution puts only code in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page);
    await select(page, 'linked');
    const source = 'def adversary(oracle) -> int:\n    return 1  # shared\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-exercise')).toHaveValue('linked');
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
    test(`Challenge result and error pass accessibility at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await enter(page);
      await select(page, 'linked');
      await page.locator('#student-code').fill(LINKED_SOLUTION);
      await runBatch(page, 10);
      await page.evaluate(() => window.scrollTo(0, 0));
      await scan(page, 'Challenge complete');
      await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 2\n');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await page.evaluate(() => window.scrollTo(0, 0));
      await scan(page, 'Challenge error');
    });
  }
});
