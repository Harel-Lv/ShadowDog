import { readFile } from 'node:fs/promises';
import { test, expect } from '@playwright/test';

const game = (page) => page.frameLocator('iframe');
const points = (page, id) => game(page).locator(`[data-player-id="${id}"]`).getAttribute('data-score').then(Number);

for (const transport of ['simulated', 'webrtc']) test(`${transport} transport: two players, independent inputs, host migration and rejoin`, async ({ browser }) => {
  test.skip(transport === 'webrtc' && process.env.MULTIGAMES_REAL_WEBRTC !== '1', 'Executor cannot enumerate interfaces/gather ICE; enable on a WebRTC-capable machine.');
  test.setTimeout(90_000);
  const contextA = await browser.newContext({ viewport: { width: 1200, height: 900 } });
  const contextB = await browser.newContext({ viewport: { width: 1200, height: 900 } });
  if (transport === 'simulated') {
    const fixture = await readFile(new URL('./fixtures/sdk-test-transport.js', import.meta.url), 'utf8');
    for (const context of [contextA, contextB]) await context.route('**/multigames-sdk.js', (route) => route.fulfill({ contentType: 'text/javascript', body: fixture }));
  }
  const a = await contextA.newPage();
  const b = await contextB.newPage();
  const errors = [];
  a.on('pageerror', (error) => errors.push(error.message));
  b.on('pageerror', (error) => errors.push(error.message));
  await a.goto('/shell?room=801234&id=runner-a&name=Harel');
  await expect(game(a).locator('#connection')).toContainText('Host');
  await expect(game(a).locator('#status')).toContainText('Waiting for another runner');
  await b.goto('/shell?room=801234&id=runner-b&name=Friend');
  await expect(game(b).locator('#players .runner-card')).toHaveCount(2, { timeout: 15_000 });
  await expect(game(a).locator('#connection')).toContainText('2/2');
  await expect(game(b).locator('#connection')).toContainText('Peer');
  await game(a).getByRole('button', { name: 'Shadow Fox' }).click();
  await expect(game(b).locator('#opponent-view figcaption')).toHaveAttribute('data-skin', 'player-fox');
  await expect(game(a).locator('#local-view figcaption')).toHaveAttribute('data-skin', 'player-fox');
  await game(a).getByRole('button', { name: 'Shadow Tiger' }).click();
  await expect(game(b).locator('#opponent-view figcaption')).toHaveAttribute('data-skin', 'player-tiger');
  await expect(game(a).locator('#local-view figcaption')).toHaveAttribute('data-skin', 'player-tiger');
  await game(b).getByRole('button', { name: 'Shadow Cat' }).click();
  await expect(game(a).locator('#opponent-view figcaption')).toHaveAttribute('data-skin', 'player-cat');
  await expect(game(b).locator('#local-view figcaption')).toHaveAttribute('data-skin', 'player-cat');
  for (const frame of [game(a), game(b)]) {
    await expect(frame.locator('#join-form')).toBeHidden();
    await expect(frame.locator('#copy')).toBeHidden();
    await expect(frame.locator('.solo')).toBeHidden();
    await expect(frame.locator('#ready')).toBeHidden();
  }
  await expect(game(a).locator('#debug')).toHaveAttribute('data-phase', 'racing', { timeout: 15_000 });
  await expect(game(b).locator('#debug')).toHaveAttribute('data-phase', 'racing');
  const dimensions = (page) => game(page).locator('#race').evaluate((canvas) => [canvas.width, canvas.height]);
  expect(await dimensions(a)).toEqual([500, 500]);
  expect(await dimensions(b)).toEqual([500, 500]);
  for (const [page, localId, opponentId] of [[a, 'runner-a', 'runner-b'], [b, 'runner-b', 'runner-a']]) {
    const frame = game(page);
    await expect(frame.locator('#local-view figcaption')).toHaveAttribute('data-player-id', localId);
    await expect(frame.locator('#opponent-view figcaption')).toHaveAttribute('data-player-id', opponentId);
    const localCanvas = frame.locator('#race');
    const opponent = frame.locator('#opponent-race');
    await expect(opponent).toBeVisible();
    const [localBox, opponentBox] = await Promise.all([localCanvas.boundingBox(), opponent.boundingBox()]);
    expect(localBox.x + localBox.width).toBeLessThan(opponentBox.x);
    expect(localBox.y).toBe(opponentBox.y);
    expect(localBox.width).toBe(500);
    expect(opponentBox.width).toBe(500);
    const sprites = await frame.locator('#race, #opponent-race').evaluateAll((canvases) =>
      canvases.map((canvas) => Array.from(canvas.getContext('2d').getImageData(0, 365, 100, 85).data)));
    expect(sprites[0]).not.toEqual(sprites[1]);
  }
  await game(a).locator('#race').click();
  await a.keyboard.press('ArrowRight');
  await game(b).locator('#race').click();
  await b.keyboard.press('ArrowLeft');
  await expect.poll(() => points(a, 'runner-a')).toBeGreaterThan(2);
  await expect.poll(() => points(a, 'runner-b')).toBeGreaterThan(2);
  await a.keyboard.down('ArrowDown');
  await expect.poll(async () => (await points(a, 'runner-b')) - (await points(a, 'runner-a'))).toBeGreaterThan(2);
  await a.keyboard.up('ArrowDown');
  await expect.poll(async () => Math.abs(await points(a, 'runner-a') - await points(b, 'runner-a'))).toBeLessThan(3);
  await expect(game(a).locator('#race-lead')).toHaveText(/Friend leads by \d+ pts/);
  await expect(game(b).locator('#race-lead')).toHaveText(/You lead by \d+ pts/);
  const markers = await game(a).locator('.progress-marker').evaluateAll((canvases) =>
    canvases.map((canvas) => canvas.toDataURL()));
  expect(new Set(markers).size).toBe(2);
  await expect(game(a).getByRole('meter', { name: 'Friend', exact: true })).toHaveAttribute('aria-valuemax', '100');
  await a.screenshot({ path: '/tmp/shadowdog-race-preview.png', fullPage: true });
  const before = await points(b, 'runner-b');
  const round = await game(b).locator('#debug').getAttribute('data-round');
  await a.close();
  await expect(game(b).locator('#connection')).toContainText('Host', { timeout: 15_000 });
  await expect(game(b).locator('#debug')).toHaveAttribute('data-migrations', '1');
  await expect(game(b).locator('#debug')).toHaveAttribute('data-round', round);
  await expect(game(b).locator('#status')).toContainText('Race paused');
  const pausedDistance = await points(b, 'runner-b');
  await b.waitForTimeout(300);
  expect(await points(b, 'runner-b')).toBe(pausedDistance);
  await expect(game(b).locator('[data-player-id="runner-a"]')).toContainText('Disconnected');
  const returning = await contextA.newPage();
  returning.on('pageerror', (error) => errors.push(error.message));
  await returning.goto('/shell?room=801234&id=runner-a&name=Harel');
  await expect(game(returning).locator('#players .runner-card')).toHaveCount(2, { timeout: 15_000 });
  await expect(game(returning).locator('#connection')).toContainText('Peer');
  await expect(game(returning).locator('#debug')).toHaveAttribute('data-phase', 'racing');
  await expect(game(returning).locator('#debug')).toHaveAttribute('data-round', round);
  expect(await points(returning, 'runner-a')).toBeGreaterThan(2);
  await expect(game(b).locator('[data-player-id="runner-a"]')).not.toContainText('Disconnected');
  await expect(game(returning).locator('#opponent-view figcaption')).toHaveAttribute('data-skin', 'player-cat');
  await returning.setViewportSize({ width: 390, height: 844 });
  const narrow = game(returning);
  const localBox = await narrow.locator('#race').boundingBox();
  const opponent = narrow.locator('#opponent-race');
  const compact = await opponent.boundingBox();
  expect(compact.width).toBeLessThan(localBox.width);
  expect(compact.y).toBeGreaterThan(localBox.y);
  const toggle = narrow.getByRole('button', { name: 'Enlarge opponent view' });
  await toggle.click();
  await expect(narrow.getByRole('button', { name: 'Shrink opponent view' })).toHaveAttribute('aria-expanded', 'true');
  expect((await opponent.boundingBox()).width).toBe(localBox.width);
  await narrow.getByRole('button', { name: 'Shrink opponent view' }).click();
  expect((await opponent.boundingBox()).width).toBe(compact.width);
  expect(errors).toEqual([]);
  await contextA.close(); await contextB.close();
});

test('points results, replay delivery and rematch remain synchronized', async ({ browser }) => {
  test.setTimeout(70000);
  const fixture = await readFile(new URL('./fixtures/sdk-test-transport.js', import.meta.url), 'utf8');
  const rules = await readFile(new URL('../dist/multigames/race__rules.js', import.meta.url), 'utf8');
  const a = await browser.newPage();
  const b = await browser.newPage({ viewport: { width: 390, height: 844 } });
  try {
    for (const [page, name] of [[a, 'Harel'], [b, 'Friend']]) {
      await page.route('**/multigames-sdk.js', route => route.fulfill({contentType:'text/javascript',body:fixture}));
      // Accelerate this UI test only. Production rules and server replay checks stay at 90 s.
      await page.route('**/race__rules.js', route => route.fulfill({contentType:'text/javascript',body:rules.replace('ROUND_MS = 90000','ROUND_MS = 12000')}));
      await page.route('https://shadowdog-global-scores.nearbyknot5.chatgpt.site/**', route => route.fulfill({status:503,contentType:'application/json',body:'{"error":"Offline test"}'}));
      await page.goto(`/shell?room=801249&id=${name}&name=${name}`);
    }
    const host=game(a),peer=game(b);
    await expect(peer.locator('#debug')).toHaveAttribute('data-phase','racing',{timeout:15000});
    await host.locator('#race').click();await a.keyboard.press('ArrowRight');
    await expect(host.getByRole('heading',{name:'You win!'})).toBeVisible({timeout:25000});
    await expect(peer.getByRole('heading',{name:'Harel wins!'})).toBeVisible();
    for(const frame of [host,peer]){
      await expect(frame.locator('#victory')).toBeVisible();
      await expect(frame.locator('#result-reason')).toHaveText('Harel (Shadow Dog) earned the highest score.');
      await expect(frame.locator('#result-scores dd')).toHaveCount(2);
      await expect(frame.locator('#race-lead')).toHaveText('Final scores');
      await expect(frame.locator('body')).not.toContainText(/\d+ m finish/);
    }
    const scores=await host.locator('#result-scores dd').allTextContents();
    expect(await peer.locator('#result-scores dd').allTextContents()).toEqual([...scores].reverse());
    await a.screenshot({path:'/tmp/shadowdog-points-results.png',fullPage:true});
    await host.getByRole('button',{name:'Play again'}).click();
    await expect(host.getByRole('button',{name:'Ready — waiting for opponent'})).toBeDisabled();
    await expect(host.locator('#result-scores dd')).toHaveText(scores);
    await peer.getByRole('button',{name:'Play again'}).click();
    await expect(peer.locator('#debug')).toHaveAttribute('data-round','2');
    await expect(peer.locator('#race-result')).toBeHidden();
    await expect(peer.locator('#victory')).toBeHidden();
  } finally {await a.close();await b.close()}
});

test('multiplayer mobile lobby and touch controls fit the viewport', async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
  const page = await context.newPage();
  await page.goto('/shell?room=801235&id=mobile&name=Mobile');
  const frame = game(page);
  await expect(frame.locator('#connection')).toContainText('Host');
  await expect(frame.locator('.touch')).toBeHidden();
  const gameFrame = page.frames().find((entry) => entry !== page.mainFrame());
  expect(await gameFrame.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await context.close();
});

test('unmodified SDK completes platform handshake and signaling roster for two players', async ({ browser }) => {
  const context = await browser.newContext();
  const a = await context.newPage(); const b = await context.newPage();
  await a.goto('/shell?room=801236&platformOnly=1&id=official-a&name=Harel');
  await expect(game(a).locator('#connection')).toContainText('Host');
  await b.goto('/shell?room=801236&platformOnly=1&id=official-b&name=Friend');
  await expect(game(a).locator('#connection')).toContainText('2/2');
  await expect(game(b).locator('#connection')).toContainText('Peer · 2/2');
  for (const page of [a, b]) {
    expect(await page.evaluate(() => window.initCount)).toBe(1);
    await expect(game(page).locator('#room-input')).toBeHidden();
  }
  await context.close();
});

test('race SDK load failure is visible and leaves a retry control', async ({ page }) => {
  await page.route('**/multigames-sdk.js', (route) => route.abort());
  await page.goto('/');
  await expect(page.locator('#status')).toContainText('Could not connect');
  await expect(page.locator('#ready')).toBeDisabled();
  await expect(page.locator('#join')).toBeEnabled();
});

test('both players publish server-verified scores to the same persistent leaderboard', async ({ browser }) => {
  test.setTimeout(90000);
  const { leaderboardDatabase } = await import('./fixtures/leaderboard-db.mjs');
  const { default: api } = await import('../server/ranked/worker.mjs');
  const db=await leaderboardDatabase();
  const fixture=await readFile(new URL('./fixtures/sdk-test-transport.js',import.meta.url),'utf8');
  const a=await browser.newPage(),b=await browser.newPage();
  try {
    for (const [page,id] of [[a,'RankedA'],[b,'RankedB']]) {
      await page.route('**/multigames-sdk.js',route=>route.fulfill({contentType:'text/javascript',body:fixture}));
      await page.route('https://shadowdog-global-scores.nearbyknot5.chatgpt.site/**',async route=>{
        const request=route.request();
        const response=await api.fetch(new Request(request.url(),{
          method:request.method(),headers:request.headers(),
          ...(request.postData()?{body:request.postData()}:{}),
        }),{DB:db});
        await route.fulfill({status:response.status,headers:Object.fromEntries(response.headers),body:await response.text()});
      });
      await page.goto(`/shell?room=801298&id=${id}&name=${id}`);
    }
    await expect(game(a).locator('#debug')).toHaveAttribute('data-phase','racing',{timeout:15000});
    for (const page of [a,b]) {await game(page).locator('#race').click();await page.keyboard.press('ArrowRight')}
    for (const page of [a,b]) await expect(game(page).locator('#ranking-status')).toContainText('Verified score saved:',{timeout:50000});
    await game(a).locator('#scores-refresh').click();
    await expect(game(a).locator('#global-scores li')).toHaveCount(2);
    await expect(game(a).locator('#global-scores')).toContainText('RankedA');
    await expect(game(a).locator('#global-scores')).toContainText('RankedB');
    expect(db.sqlite.prepare('SELECT COUNT(*) AS n FROM runs').get().n).toBe(2);
    await a.reload();
    await expect(game(a).locator('#global-scores li')).toHaveCount(2);
    await a.screenshot({path:'/tmp/shadowdog-global-scores.png',fullPage:true});
  } finally {await a.close();await b.close();db.sqlite.close()}
});

test('two real SDK sessions with blocked WebRTC auto-start via relay and reserve different skins', async ({browser}) => {
  const { leaderboardDatabase } = await import('./fixtures/leaderboard-db.mjs');
  const { default: api } = await import('../server/ranked/worker.mjs');
  const DB = await leaderboardDatabase();
  const rules = await readFile(new URL('../dist/multigames/race__rules.js', import.meta.url), 'utf8');
  const host = await browser.newPage();
  const peer = await browser.newPage({viewport:{width:390,height:844},hasTouch:true,isMobile:true});
  let holdUpdates = false;
  let resume;
  const gate = new Promise(resolve => { resume = resolve; });
  try {
    for (const [page,id] of [[host,'host'],[peer,'peer']]) {
      await page.addInitScript(() => {
        window.RTCPeerConnection = undefined;
        localStorage.setItem('shadowdog_skin','player-tiger');
      });
      await page.route('https://shadowdog-global-scores.nearbyknot5.chatgpt.site/**', async route => {
        const request = route.request();
        if (!request.url().endsWith('/relay')) return route.abort();
        if (page === peer && holdUpdates) await gate;
        const response = await api.fetch(new Request(request.url(),{method:'POST',body:request.postData()}),{DB});
        await route.fulfill({status:response.status,headers:Object.fromEntries(response.headers),body:await response.text()});
      });
      await page.route('**/race__rules.js', route => route.fulfill({contentType:'text/javascript',body:rules.replace('ROUND_MS = 90000','ROUND_MS = 12000')}));
      await page.goto('/shell?platformOnly=1&room=847392&id='+id);
      await expect(game(page).locator('#connection')).toContainText(id === 'host' ? 'Host' : 'Peer');
    }
    await expect(game(peer).locator('#players .runner-card')).toHaveCount(2,{timeout:12000});
    await expect(game(peer).locator('#skins [data-skin="player-tiger"]')).toBeDisabled();
    await game(peer).getByRole('button',{name:'Shadow Cat'}).tap();
    await expect(game(host).locator('#skins [data-skin="player-cat"]')).toBeDisabled();
    for (const page of [host,peer]) {
      await expect(game(page).locator('#debug')).toHaveAttribute('data-phase','racing',{timeout:15000});
      expect(await page.evaluate(()=>window.initCount)).toBe(1);
    }
    const canvas = game(peer).locator('#race');
    await canvas.evaluate(element => {
      const ctx = element.getContext('2d');
      const draw = ctx.drawImage.bind(ctx);
      ctx.drawImage = (image, ...args) => {
        if (image.id === 'player-cat' && args.length === 8) element.dataset.dogY = args[5];
        draw(image, ...args);
      };
    });
    await expect(canvas).toHaveAttribute('data-dog-y', /.+/);
    const ground = Number(await canvas.getAttribute('data-dog-y'));
    await game(peer).locator('[data-action="jump"]').tap({trial:true});
    holdUpdates = true;
    try {
      await game(peer).locator('[data-action="jump"]').tap();
      await expect.poll(async () => Number(await canvas.getAttribute('data-dog-y')),
        {timeout:450, intervals:[16,32,50]}).toBeLessThan(ground - 20);
    } finally {
      resume();
      holdUpdates = false;
    }
    await game(peer).locator('[data-action="run"]').tap();
    await expect.poll(()=>points(host,'peer')).toBeGreaterThan(0);
    await expect.poll(()=>points(peer,'peer')).toBeGreaterThan(0);
    await expect(game(peer).getByRole('button',{name:'Play again'})).toBeVisible({timeout:24000});
    await game(host).getByRole('button',{name:'Play again'}).click();
    await game(peer).getByRole('button',{name:'Play again'}).tap();
    for (const page of [host,peer]) {
      await expect(game(page).locator('#debug')).toHaveAttribute('data-round','2');
      await expect(game(page).locator('#debug')).toHaveAttribute('data-phase','racing',{timeout:10000});
    }
  } finally {
    await host.close();
    await peer.close();
    DB.sqlite.close();
  }
});
