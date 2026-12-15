// Bundled into index.html so both modes run in the original platform iframe.
async function launch() {
  const config = window.SHADOWDOG_CONFIG;
  const embedded = window.parent !== window;
  let solo = false;
  if (embedded) {
    const { createMultiGamesSDK } = await import('./multigames-sdk.js');
    const sdk = createMultiGamesSDK();
    let muted = false;
    const unsubscribe = sdk.onAudioMuteToggle(value => { muted = value; });
    config.connection = { sdk, unsubscribe, get muted() { return muted; } };
    const context = await sdk.init({ maxPlayers: 2 });
    solo = context.mode === 'SINGLEPLAYER';
    if (!solo && (context.mode !== 'MULTIPLAYER' || !context.lobby)) {
      throw new Error('Missing MultiGames room');
    }
  }
  const template = document.getElementById(solo ? 'solo-screen' : 'race-screen');
  document.getElementById('race-css').disabled = solo;
  document.body.replaceChildren(template.content.cloneNode(true));
  if (solo) {
    document.title = 'Shadow Dog';
    await Promise.all(Array.from(document.images, image => image.decode()));
    await import('./main.js');
  } else {
    await import('./race__main.js');
  }
}

launch().catch(error => {
  window.SHADOWDOG_CONFIG.connection?.sdk.disconnect();
  console.error(error);
  const retry = document.createElement('button');
  retry.textContent = 'Retry';
  retry.onclick = () => location.reload();
  document.body.replaceChildren('Could not load Shadow Dog. ', retry);
});
