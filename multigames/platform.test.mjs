import test from 'node:test';
import assert from 'node:assert/strict';
import { createLocalScores, connectSingleplayer } from '../client/platform.js';
import { GameAudio } from '../client/audio.js';

test('local bests survive reload, stay separate by difficulty and reject invalid scores', () => {
  const data = new Map();
  const storage = { getItem: (key) => data.get(key), setItem: (key, value) => { data.set(key, value); return true; } };
  const scores = createLocalScores(storage);
  assert.equal(scores.save('Harel', 20, 'easy'), true);
  scores.save('Harel', 10, 'easy');
  scores.save('Harel', 5, 'hard');
  assert.equal(scores.save('Harel', -1, 'easy'), false);
  assert.equal(scores.save('Harel', 999, 'unknown'), false);
  const restored = createLocalScores(storage);
  assert.equal(restored.list('easy')[0].score, 20);
  assert.equal(restored.list('hard')[0].score, 5);
});

test('unavailable or damaged storage does not prevent session scores', () => {
  const scores = createLocalScores({ getItem: () => 'broken', setItem: () => false });
  assert.equal(scores.save('Guest', 10, 'normal'), false);
  assert.equal(scores.list('normal')[0].score, 10);
});

test('singleplayer initializes once, catches initial mute and tears down once', async () => {
  let callback;
  let disconnected = 0;
  let unsubscribed = 0;
  const muted = [];
  const platform = await connectSingleplayer({ setPlatformMuted: (value) => muted.push(value) }, () => ({
    onAudioMuteToggle(fn) { callback = fn; return () => { unsubscribed++; }; },
    async init(options) {
      assert.deepEqual(options, { mode: 'SINGLEPLAYER', maxPlayers: 1 });
      callback(true);
      return { localPlayer: { name: 'Harel' } };
    },
    disconnect() { disconnected++; },
  }));
  assert.equal(platform.playerName, 'Harel');
  assert.deepEqual(muted, [true]);
  platform.close();
  platform.close();
  assert.equal(disconnected, 1);
  assert.equal(unsubscribed, 1);
});

test('failed initialization cleans up and propagates failure', async () => {
  let closed = false;
  await assert.rejects(connectSingleplayer({}, () => ({
    onAudioMuteToggle: () => () => {},
    init: async () => { throw new Error('offline'); },
    disconnect: () => { closed = true; },
  })), /offline/);
  assert.equal(closed, true);
});

test('platform mute cannot be overridden by the sound button and preserves user preference', () => {
  const audio = new GameAudio({ muted: true });
  audio.bgmTrack = { muted: true };
  audio.setPlatformMuted(true);
  audio.toggleMuted();
  assert.equal(audio.muted, false);
  assert.equal(audio.bgmTrack.muted, true);
  audio.setPlatformMuted(false);
  assert.equal(audio.bgmTrack.muted, false);
  audio.setMuted(true);
  audio.setPlatformMuted(true);
  audio.setPlatformMuted(false);
  assert.equal(audio.bgmTrack.muted, true);
});
