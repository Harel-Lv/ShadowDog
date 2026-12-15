// Standalone uses its existing API; only the MultiGames build enables this adapter.
export const browserStorage = {
  getItem(key) {
    try { return globalThis.localStorage.getItem(key); } catch { return null; }
  },
  setItem(key, value) {
    try { globalThis.localStorage.setItem(key, value); return true; } catch { return false; }
  },
};

export function createLocalScores(storage = browserStorage) {
  const key = 'shadowdog_multigames_scores_v1';
  let scores = [];
  try {
    const saved = JSON.parse(storage.getItem(key) || '[]');
    if (Array.isArray(saved)) scores = saved.filter((row) =>
      row && typeof row.name === 'string' && Number.isInteger(row.score) && row.score >= 0 &&
      ['easy', 'normal', 'hard'].includes(row.difficulty));
  } catch { /* A damaged or unavailable save must not prevent play. */ }
  return {
    list(difficulty) {
      return scores.filter((row) => row.difficulty === difficulty)
        .sort((a, b) => b.score - a.score).slice(0, 5);
    },
    save(name, score, difficulty) {
      if (!Number.isInteger(score) || score < 0 || !['easy', 'normal', 'hard'].includes(difficulty)) return false;
      const previous = scores.find((row) => row.name === name && row.difficulty === difficulty);
      if (previous && previous.score >= score) return true;
      scores = scores.filter((row) => row !== previous);
      scores.push({ name, score, difficulty, created_at: new Date().toISOString() });
      // Bound the save file while keeping the best scores in each difficulty.
      scores = ['easy', 'normal', 'hard'].flatMap((level) =>
        scores.filter((row) => row.difficulty === level).sort((a, b) => b.score - a.score).slice(0, 5));
      return storage.setItem(key, JSON.stringify(scores));
    },
  };
}

export async function connectSingleplayer(audio, sdkFactory) {
  const connection = globalThis.SHADOWDOG_CONFIG?.connection;
  if (!connection && !sdkFactory) {
    // This module is copied from the exactly pinned dependency into the flat build.
    const sdkModule = await import('./multigames-sdk.js');
    sdkFactory = sdkModule.createMultiGamesSDK;
  }
  const sdk = connection?.sdk ?? sdkFactory();
  if (connection) {
    connection.unsubscribe();
    audio.setPlatformMuted(connection.muted);
  }
  // Subscribe before init so an initial platform mute message is never missed.
  const stopMute = sdk.onAudioMuteToggle((muted) => audio.setPlatformMuted(muted));
  try {
    const session = connection ? sdk.getContext() : await sdk.init({ mode: 'SINGLEPLAYER', maxPlayers: 1 });
    const scores = createLocalScores();
    let closed = false;
    return {
      playerName: session.localPlayer.name || 'Player',
      scores,
      close() {
        if (closed) return;
        closed = true;
        stopMute();
        sdk.disconnect();
      },
    };
  } catch (error) {
    stopMute();
    sdk.disconnect();
    throw error;
  }
}
