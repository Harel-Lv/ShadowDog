import { test, expect } from '@playwright/test';

test('real SDK boots standalone, completes a game, saves a local best and reloads', async ({ page }) => {
  const errors = [];
  const remote = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('request', (request) => {
    if (!request.url().startsWith('http://127.0.0.1:4173/')) remote.push(request.url());
  });
  await page.addInitScript(() => { Math.random = () => 0.99; });
  await page.clock.install();
  await page.goto('/solo.html?name=Harel');
  await expect(page.locator('#authStatusTop')).toHaveText('Harel');
  await expect(page.locator('#openLoginButton')).toBeHidden();
  await expect(page.locator('#adminPanelButton')).toBeHidden();
  const images = await page.locator('img').evaluateAll((elements) => elements.every((img) => img.complete && img.naturalWidth > 0));
  expect(images).toBe(true);
  await page.locator('#startButton').click();
  await page.getByRole('button', { name: 'Shadow Cat' }).click();
  await expect(page.locator('#skins [data-skin="player-cat"]')).toHaveAttribute('aria-pressed', 'true');
  await page.getByRole('button', { name: 'Shadow Fox' }).click();
  await expect(page.locator('#skins [data-skin="player-fox"]')).toHaveAttribute('aria-pressed', 'true');
  await page.getByRole('button', { name: 'Shadow Tiger' }).click();
  await expect(page.locator('#skins [data-skin="player-tiger"]')).toHaveAttribute('aria-pressed', 'true');
  await page.locator('input[value="easy"]').check();
  await page.locator('#confirmStart').click();
  await page.keyboard.down('ArrowRight');
  await page.clock.runFor(30_000);
  await page.keyboard.up('ArrowRight');
  await expect(page.locator('#restartBtn')).toBeVisible();
  await expect(page.locator('#solo-victory')).toHaveAttribute('data-skin', 'player-tiger');
  await expect(page.locator('#toast')).not.toContainText('not saved');
  expect(await page.evaluate(() => JSON.parse(localStorage.getItem('shadowdog_multigames_scores_v1'))[0].name)).toBe('Harel');
  await page.locator('#restartBtn').click();
  await expect(page.locator('#startButton')).toBeEnabled();
  await page.locator('#scoresButton').click();
  await expect(page.locator('#scoresListEasy')).toContainText('Harel');
  await expect(page.locator('.scoresNotice')).toContainText('this browser only');
  expect(errors).toEqual([]);
  expect(remote).toEqual([]);
});

test('real SDK consumes iframe identity and platform mute without overriding user mute', async ({ page }) => {
  await page.addInitScript(() => {
    const NativeAudio = window.Audio;
    window.testTracks = [];
    window.Audio = class extends NativeAudio {
      constructor(...args) { super(...args); window.testTracks.push(this); }
    };
  });
  await page.route('**/shell', (route) => route.fulfill({
    contentType: 'text/html',
    body: `<script>
      addEventListener('message', (event) => {
        if (event.data?.type === 'INIT') event.source.postMessage({
          type: 'INIT:RESPONSE', requestId: event.data.requestId,
          payload: { localPlayer: { id: 'platform-user', name: 'Platform Harel' } }
        }, '*');
      });
    </script><iframe src="/solo.html" width="800" height="800"></iframe>`,
  }));
  await page.goto('/shell');
  const game = page.frameLocator('iframe');
  await expect(game.locator('#authStatusTop')).toHaveText('Platform Harel');
  await game.locator('#audioToggleButton').click();
  const frame = page.frames().find((entry) => entry !== page.mainFrame());
  const trackMuted = () => frame.evaluate(() => window.testTracks[0].muted);
  await expect.poll(trackMuted).toBe(true);
  await page.evaluate(() => document.querySelector('iframe').contentWindow.postMessage({ type: 'MUTE_AUDIO' }, '*'));
  await game.locator('#audioToggleButton').click();
  await expect(game.locator('#audioToggleButton')).toHaveText('Sound: On');
  await expect.poll(trackMuted).toBe(true);
  await page.evaluate(() => document.querySelector('iframe').contentWindow.postMessage({ type: 'UNMUTE_AUDIO' }, '*'));
  await expect.poll(trackMuted).toBe(false);
  await game.locator('#audioToggleButton').click();
  await page.evaluate(() => {
    const target = document.querySelector('iframe').contentWindow;
    target.postMessage({ type: 'MUTE_AUDIO' }, '*');
    target.postMessage({ type: 'UNMUTE_AUDIO' }, '*');
  });
  await expect.poll(trackMuted).toBe(true);
  await game.locator('#startButton').click();
  await game.locator('#confirmStart').click();
  await expect(game.locator('#canvas1')).toBeVisible();
});

test('blocked browser storage still permits mobile play', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const page = await context.newPage();
  await page.addInitScript(() => {
    Object.defineProperty(window, 'localStorage', { get() { throw new DOMException('Blocked', 'SecurityError'); } });
  });
  await page.goto('/solo.html');
  await expect(page.locator('#startButton')).toBeEnabled();
  await page.locator('#startButton').click();
  await page.locator('#confirmStart').click();
  await expect(page.locator('#touchControls')).toBeVisible();
  await page.locator('[data-key="ArrowUp"]').tap();
  await expect(page.locator('#canvas1')).toBeVisible();
  await context.close();
});

test('missing SDK leaves a visible failure and prevents starting', async ({ page }) => {
  await page.route('**/multigames-sdk.js', (route) => route.abort());
  await page.goto('/solo.html');
  await expect(page.locator('#authStatusTop')).toContainText('Connection failed');
  await expect(page.locator('#startButton')).toBeDisabled();
});

test('solo releases keyboard and touch input on blur and hiding', async ({ page }) => {
  await page.goto('/solo.html?name=Harel');
  await page.evaluate(async () => {
    const { InputHandler } = await import('./input.js');
    const handler = new InputHandler({ paused: false });
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight' }));
    if (!handler.keys.includes('ArrowRight')) throw Error('Key not pressed');
    window.dispatchEvent(new Event('blur'));
    if (handler.keys.length) throw Error('Blur left keys pressed');
    const button = document.querySelector('[data-key="ArrowUp"]');
    button.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true, cancelable: true }));
    button.dispatchEvent(new PointerEvent('pointerup', { bubbles: true, cancelable: true }));
    if (!handler.releaseTimers.size) throw Error('Expected a pending touch release');
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    document.dispatchEvent(new Event('visibilitychange'));
    if (handler.keys.length || handler.releaseTimers.size || document.querySelector('.is-pressed')) {
      throw Error('Hidden page left input active');
    }
    delete document.hidden;
  });
});

test('platform Single-Player opens solo directly from the shared entrypoint', async ({ page }) => {
  const signaling = [];
  page.on('websocket', (socket) => signaling.push(socket.url()));
  await page.goto('/shell?mode=SINGLEPLAYER&room=801237&id=solo-entry&name=Platform%20Solo');
  const game = page.frameLocator('iframe');
  await expect(game.locator('#authStatusTop')).toHaveText('Platform Solo');
  await expect(game.locator('#startButton')).toBeEnabled();
  await expect(game.locator('#ready')).toHaveCount(0);
  await game.locator('#startButton').click();
  await game.locator('#confirmStart').click();
  await expect(game.locator('#canvas1')).toBeVisible();
  expect(signaling).toEqual([]);
  expect(await page.evaluate(() => window.initCount)).toBe(1);
  expect(page.frames()[1].url()).toContain('/index.html');
});
