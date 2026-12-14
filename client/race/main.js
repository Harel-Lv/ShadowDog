import { GameAudio } from '../audio.js';
import { browserStorage } from '../platform.js';
import { FIELD, RaceGame } from './game.js';
import { RaceSession } from './network.js';
import { RaceRenderer } from './renderer.js';

const element = (id) => document.getElementById(id);
const game = new RaceGame(0x5ad0d09);
const renderer = new RaceRenderer(element('race'));
const audio = new GameAudio({ muted: browserStorage.getItem('shadowdog_audio_muted') === '1' });
const pressed = new Map();
const keyboard = new Set();
const inputUntil = new Map();
function keepTap(action) {
  if (action) inputUntil.set(action, performance.now() + 80);
}
const keyActions = { ArrowUp: 'jump', Space: 'jump', Enter: 'roll', ArrowDown: 'dive', ArrowLeft: 'brake', ArrowRight: 'run' };
let session = null;
let busy = false;
let closed = false;
let stopAudio = null;
let lastTime = performance.now();
let lastRoundAudio = null;
let lastLocal = null;
let lastPhase = null;
let cardSignature = '';

function updateSoundLabel() { element('sound').textContent = audio.muted ? 'Sound: Off' : 'Sound: On'; }
function unlockAudio() { audio.ensureStarted(); }
window.addEventListener('pointerdown', unlockAudio, { once: true });
window.addEventListener('keydown', unlockAudio, { once: true });
element('sound').addEventListener('click', () => {
  audio.toggleMuted(); browserStorage.setItem('shadowdog_audio_muted', audio.muted ? '1' : '0'); updateSoundLabel();
});
updateSoundLabel();

function clearInput() {
  keyboard.clear(); pressed.clear(); inputUntil.clear();
  document.querySelectorAll('[data-action]').forEach((button) => button.classList.remove('pressed'));
}
window.addEventListener('keydown', (event) => {
  if (['INPUT', 'TEXTAREA', 'BUTTON'].includes(event.target?.tagName) || event.target?.isContentEditable) return;
  if (event.code === 'KeyI' && !event.repeat) element('debug').hidden = !element('debug').hidden;
  if (keyActions[event.code]) { event.preventDefault(); keyboard.add(event.code); keepTap(keyActions[event.code]); }
});
window.addEventListener('keyup', (event) => keyboard.delete(event.code));
window.addEventListener('blur', clearInput);
document.addEventListener('visibilitychange', () => { if (document.hidden) clearInput(); });
for (const button of document.querySelectorAll('[data-action]')) {
  button.addEventListener('pointerdown', (event) => {
    event.preventDefault(); button.setPointerCapture(event.pointerId);
    pressed.set(event.pointerId, button.dataset.action); keepTap(button.dataset.action); button.classList.add('pressed');
  });
  const release = (event) => { pressed.delete(event.pointerId); button.classList.remove('pressed'); };
  button.addEventListener('pointerup', release);
  button.addEventListener('pointercancel', release);
  button.addEventListener('lostpointercapture', release);
}
function input() {
  const actions = new Set([...pressed.values(), ...[...keyboard].map((key) => keyActions[key])]);
  for (const [action, until] of inputUntil) {
    if (until > performance.now()) actions.add(action);
    else inputUntil.delete(action);
  }
  return Object.fromEntries(['jump', 'roll', 'dive', 'run', 'brake'].map((key) => [key, actions.has(key)]));
}

async function connect(room) {
  if (busy) return;
  if (room && !/^\d{6}$/.test(room)) { element('status').textContent = 'Enter a six-digit room code.'; return; }
  busy = true; closed = false;
  document.body.classList.remove('race-active');
  element('join').disabled = true; element('ready').disabled = true;
  element('status').textContent = 'Connecting to MultiGames…';
  session?.close(); session = null; stopAudio?.(); clearInput(); audio.stopBgm();
  let sdk;
  try {
    const { createMultiGamesSDK } = await import('../multigames-sdk.js');
    sdk = createMultiGamesSDK();
    stopAudio = sdk.onAudioMuteToggle((muted) => audio.setPlatformMuted(muted));
    const context = await sdk.init({ mode: 'MULTIPLAYER', maxPlayers: 2, logLevel: new URL(location.href).searchParams.has('debug') ? 'LOG' : 'ERROR', ...(room ? { roomCode: room } : {}) });
    if (closed) { sdk.disconnect(); return; }
    if (context.players.length > 2 || !context.lobby) throw new Error('A two-player MultiGames room is required.');
    game.applySnapshot(new RaceGame(0x5ad0d09).snapshot());
    session = new RaceSession(sdk, game);
    cardSignature = ''; lastLocal = null; lastPhase = null; lastRoundAudio = null;
    element('room').textContent = context.roomCode;
    element('copy').textContent = 'Copy room code';
    element('room-input').value = context.roomCode;
    const url = new URL(location.href);
    url.searchParams.set('room', context.roomCode);
    history.replaceState(null, '', url);
  } catch (error) {
    sdk?.disconnect(); session = null;
    element('status').textContent = `Could not connect: ${error.message}. Use Join room to retry.`;
    element('connection').textContent = 'Disconnected';
  } finally { busy = false; element('join').disabled = false; }
}

element('join-form').addEventListener('submit', (event) => {
  event.preventDefault(); connect(element('room-input').value.trim());
});
element('ready').addEventListener('click', () => { audio.ensureStarted(); session?.ready(); element('ready').blur(); });
element('copy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(element('room').textContent); element('copy').textContent = 'Copied'; }
  catch { element('copy').textContent = 'Select the room code to copy'; }
});

function describeState() {
  const state = game.state;
  if (session.transportLost || session.waitingForHost) return 'Connection interrupted — waiting for the host. Your progress is saved.';
  if (!state.players.some((player) => player.id === session.localId)) return 'A race is in progress. You can join the next round.';
  if (state.phase === 'waiting') return session.roster.length < 2 ? 'Share this room code with a friend. Waiting for another runner…' : 'Both players: press Ready to race.';
  if (state.phase === 'countdown') return `Race starts in ${Math.ceil(state.countdownMs / 1000)}…`;
  if (state.phase === 'racing') return `Round ${state.round} · Hard · ${FIELD.target} m finish`;
  const names = state.players.filter((player) => state.winners.includes(player.id)).map((player) => player.name);
  return names.length !== 1 ? 'Draw! Ready for a rematch?' : `${names[0]} wins ${state.reason === 'survival' ? 'by surviving' : 'at the finish line'}! Ready for a rematch?`;
}

function updateInterface() {
  if (!session || closed) return;
  const state = game.state;
  const local = state.players.find((player) => player.id === session.localId);
  document.body.classList.toggle('race-active', ['racing', 'countdown'].includes(state.phase));
  element('connection').textContent = `${session.isHost ? 'Host' : 'Peer'} · ${session.roster.length}/2 connected`;
  element('status').textContent = describeState();
  element('ready').disabled = busy || session.transportLost || session.waitingForHost ||
    !local || !['waiting', 'finished'].includes(state.phase) || (local.ready && state.phase !== 'finished') || session.pendingReady;
  element('ready').textContent = session.pendingReady || (local?.ready && state.phase === 'waiting') ? 'Ready — waiting for opponent' : state.phase === 'finished' ? 'Ready for rematch' : 'Ready to race';
  const summary = state.players.map((player) => [player.id, player.slot, player.name, player.ready, player.connected, Math.floor(player.distance), player.lives, player.wins]);
  const signature = JSON.stringify(summary);
  if (signature !== cardSignature) {
    cardSignature = signature;
    element('players').replaceChildren(...state.players.map((player) => {
      const card = document.createElement('div'); card.className = 'runner-card';
      card.dataset.playerId = player.id; card.dataset.slot = player.slot;
      card.dataset.distance = String(Math.floor(player.distance)); card.dataset.ready = String(player.ready);
      const name = document.createElement('strong'); name.textContent = player.name + (player.id === session.localId ? ' (you)' : '');
      const details = document.createElement('span');
      details.textContent = `${Math.floor(player.distance)} m · ${player.lives} lives · ${player.wins} wins · ${!player.connected ? 'Disconnected' : player.ready ? 'Ready' : 'Not ready'}`;
      card.append(name, details); return card;
    }));
  }
  const debug = element('debug');
  debug.dataset.role = session.isHost ? 'host' : 'peer'; debug.dataset.tick = state.tick;
  debug.dataset.round = state.round; debug.dataset.phase = state.phase; debug.dataset.migrations = session.migrations;
  debug.textContent = `Role: ${session.isHost ? 'HOST' : 'PEER'} · Host: ${session.hostId}\nRound: ${state.round} · Tick: ${state.tick} · Phase: ${state.phase}\nState sequence: ${session.lastSequence} · State age: ${Math.round(performance.now() - session.lastStateAt)} ms\nHost changes: ${session.migrations} · Recovery: ${session.migrationLatency ?? '—'} ms`;
  if (local) {
    if (lastLocal?.round === state.round) {
      if (local.action === 'jump' && lastLocal.action !== 'jump') audio.playJump();
      if (local.lives < lastLocal.lives) audio.playHit();
      if (local.score > lastLocal.score) audio.playEnemyDown();
    }
    lastLocal = { round: state.round, action: local.action, lives: local.lives, score: local.score };
  }
  if (state.phase === 'racing' && lastPhase !== 'racing') audio.startBgm();
  if (state.phase === 'finished' && lastRoundAudio !== state.round) {
    lastRoundAudio = state.round; audio.onGameEnd(state.winners.includes(session.localId));
  }
  lastPhase = state.phase;
}

function frame(now) {
  if (closed) return;
  const dt = Math.min(250, now - lastTime); lastTime = now;
  if (session) {
    session.frame(dt, input());
    renderer.draw(game, session, dt);
    updateInterface();
  }
  requestAnimationFrame(frame);
}
window.addEventListener('pagehide', () => { closed = true; session?.close(); stopAudio?.(); audio.stopBgm(); });
window.addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });
connect(new URL(location.href).searchParams.get('room'));
requestAnimationFrame(frame);
