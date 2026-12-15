import { GlobalLeaderboard } from './leaderboard.js';
import { skinPicker, skins } from '../skins.js';
import { GameAudio } from '../audio.js';
import { browserStorage } from '../platform.js';
import { RaceGame } from './game.js';
import { RaceSession } from './network.js';
import { RaceRenderer } from './renderer.js';
import { RaceStandings } from './standings.js';

const element = (id) => document.getElementById(id);
const connection = window.SHADOWDOG_CONFIG?.connection;
if (connection) {
  element('join-form').style.display = 'none';
  element('copy').hidden = true;
  element('room').parentElement.hidden = true;
  document.querySelector('.solo').hidden = true;
  element('race-tutorial').querySelector('p:last-of-type').textContent =
    'Choose your runner. The race starts automatically when both players are connected.';
}
let selectionDeadline;
const game = new RaceGame(0x5ad0d09);
const standings = new RaceStandings();
const leaderboard = new GlobalLeaderboard();
const tutorialKey = 'shadowdog_race_tutorial_v1';
const tutorial = element('race-tutorial');
tutorial.hidden = Boolean(connection) || browserStorage.getItem(tutorialKey) === '1';
function dismissTutorial() {
  tutorial.hidden = true;
  browserStorage.setItem(tutorialKey, '1');
}
element('tutorial-done').addEventListener('click', dismissTutorial);
element('help').addEventListener('click', () => { tutorial.hidden = !tutorial.hidden; });
const views = [
  { figure: element('local-view'), renderer: new RaceRenderer(element('race')), isLocal: true },
  { figure: element('opponent-view'), renderer: new RaceRenderer(element('opponent-race')), isLocal: false },
];
const opponentToggle = element('opponent-toggle');
function setOpponentExpanded(expanded) {
  views[1].figure.classList.toggle('expanded', expanded);
  opponentToggle.setAttribute('aria-expanded', String(expanded));
  opponentToggle.textContent = expanded ? 'Shrink opponent view' : 'Enlarge opponent view';
}
opponentToggle.addEventListener('click', (event) => {
  setOpponentExpanded(opponentToggle.getAttribute('aria-expanded') !== 'true');
  if (event.detail > 0) opponentToggle.blur();
});
const audio = new GameAudio({ muted: browserStorage.getItem('shadowdog_audio_muted') === '1' });
const pressed = new Map();
const keyboard = new Set();
const inputUntil = new Map();
function keepTap(action) {
  if (action) inputUntil.set(action, performance.now() + 80);
}
const keyActions = { ArrowUp: 'jump', Space: 'jump', Enter: 'roll', ArrowDown: 'dive', ArrowLeft: 'brake', ArrowRight: 'run' };
let session = null;
const updateSkin = skinPicker((id) => {
  session?.selectSkin(id);
  browserStorage.setItem('shadowdog_skin', id);
});
updateSkin(null, true);
let busy = false;
let closed = false;
let stopAudio = null;
let lastTime = performance.now();
let lastRoundAudio = null;
let lastLocal = null;
let lastPhase = null;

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
  const tag = event.target?.tagName;
  if (['INPUT', 'TEXTAREA'].includes(tag) || event.target?.isContentEditable) return;
  if (tag === 'BUTTON' && ['Enter', 'Space'].includes(event.code)) return;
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
  for (const view of views) updateRunnerView(view, null);
  setOpponentExpanded(false);
  standings.reset();
  leaderboard.reset();
  let sdk;
  try {
    if (connection) {
      sdk = connection.sdk;
      connection.unsubscribe();
      audio.setPlatformMuted(connection.muted);
    } else {
      const { createMultiGamesSDK } = await import('../multigames-sdk.js');
      sdk = createMultiGamesSDK();
    }
    stopAudio = sdk.onAudioMuteToggle((muted) => audio.setPlatformMuted(muted));
    const context = connection ? sdk.getContext() : await sdk.init({
      mode: 'MULTIPLAYER',
      maxPlayers: 2,
      logLevel: new URL(location.href).searchParams.has('debug') ? 'LOG' : 'ERROR',
      ...(room ? { roomCode: room } : {}),
    });
    if (closed) { sdk.disconnect(); return; }
    if (context.players.length > 2 || !context.lobby) throw new Error('A two-player MultiGames room is required.');
    game.applySnapshot(new RaceGame(0x5ad0d09).snapshot());
    session = new RaceSession(sdk, game);
    session.selectSkin(browserStorage.getItem('shadowdog_skin'));
    lastLocal = null; lastPhase = null; lastRoundAudio = null;
    if (connection) return;
    element('room').textContent = context.roomCode;
    element('copy').textContent = 'Copy room code';
    element('room-input').value = context.roomCode;
    const url = new URL(location.href);
    url.searchParams.set('room', context.roomCode);
    history.replaceState(null, '', url);
  } catch (error) {
    sdk?.disconnect(); session = null;
    if (connection) throw error;
    element('status').textContent = `Could not connect: ${error.message}. Use Join room to retry.`;
    element('connection').textContent = 'Disconnected';
  } finally { busy = false; element('join').disabled = false; }
}

element('join-form').addEventListener('submit', (event) => {
  event.preventDefault(); connect(element('room-input').value.trim());
});
element('ready').addEventListener('click', () => { dismissTutorial(); audio.ensureStarted(); session?.ready(); element('ready').blur(); });
element('copy').addEventListener('click', async () => {
  try { await navigator.clipboard.writeText(element('room').textContent); element('copy').textContent = 'Copied'; }
  catch { element('copy').textContent = 'Select the room code to copy'; }
});

function describeState() {
  const state = game.state;
  if (state.phase === 'waiting' && session.roster.length === 2 &&
      !session.synchronized) {
    return session.relay ? 'Synchronizing both runners via backup…' : 'Synchronizing both runners…';
  }
  if (session.transportLost || session.waitingForHost) return 'Connection interrupted — waiting for the host. Your progress is saved.';
  if (state.phase === 'racing' && state.players.some((player) => !player.connected)) {
    return `Race paused · Waiting for reconnection (${Math.ceil((10000 - (state.disconnectMs ?? 0)) / 1000)} s)`;
  }
  if (state.phase === 'finished') return `Round ${state.round} complete`;
  if (!state.players.some((player) => player.id === session.localId)) return 'A race is in progress. You can join the next round.';
  if (connection && state.phase === 'waiting' && state.round === 1) {
    if (!selectionDeadline) return 'Waiting for another runner…';
    const seconds = Math.ceil((selectionDeadline - performance.now()) / 1000);
    return seconds > 0 ? `Choose your runner · ${seconds}s` : 'Synchronizing runners…';
  }
  if (state.phase === 'waiting') return session.roster.length < 2 ? 'Share this room code with a friend. Waiting for another runner…' : 'Both players: press Ready to race.';
  if (state.phase === 'countdown') return `Race starts in ${Math.ceil(state.countdownMs / 1000)}…`;
  return `Round ${state.round} · Highest score wins · 90 seconds`;
}

function updateInterface() {
  if (!session || closed) return;
  const state = game.state;
  const local = state.players.find((player) => player.id === session.localId);
  document.body.classList.toggle('race-active', ['racing', 'countdown'].includes(state.phase));
  document.querySelector('.touch').style.display = ['racing','countdown'].includes(state.phase) ? '' : 'none';
  const synced = session.synchronized;
  element('connection').textContent = `${session.isHost ? 'Host' : 'Peer'} · ${session.roster.length}/2 ${synced ? 'connected' : 'in room'}`;
  const automatic = connection && state.round === 1 && state.phase === 'waiting';
  if (automatic && local && synced) {
    selectionDeadline ??= performance.now() + 5000;
    if (performance.now() >= selectionDeadline && !local.ready && !session.pendingReady) {
      dismissTutorial();
      session.ready();
    }
  } else {
    selectionDeadline = null;
  }
  const status = describeState();
  if (element('status').textContent !== status) element('status').textContent = status;
  const showingResult = standings.update(state, session.localId);
  leaderboard.observe(session, state);
  element('series-score').textContent = state.players.map((player) => `${player.name}: ${player.wins}`).join(' · ') || 'First to 2 wins';
  element('race-rules').hidden = showingResult;
  const canRematch = state.phase === 'finished' && session.roster.some(({ id }) => id === session.localId);
  const waiting = session.pendingReady || (local?.ready && state.phase === 'waiting');
  const locked = waiting || !local || !['waiting', 'finished'].includes(state.phase);
  const taken = state.players.find(player => player.id !== session.localId)?.skin;
  updateSkin(session.selectedSkin ?? local?.skin, locked, taken);
  const ready = element('ready');
  ready.hidden = Boolean(automatic);
  ready.disabled = busy || session.transportLost || session.waitingForHost ||
    (!canRematch && (!local || state.phase !== 'waiting')) || waiting;
  const readyLabel = waiting ? 'Ready — waiting for opponent' : showingResult ? 'Play again' : 'Ready to race';
  if (ready.textContent !== readyLabel) ready.textContent = readyLabel;
  ready.classList.toggle('rematch', showingResult);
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

function updateRunnerView(view, player) {
  const { figure, isLocal } = view;
  figure.hidden = !player;
  const card = figure.querySelector('figcaption');
  card.classList.toggle('runner-card', Boolean(player));
  if (!player) {
    delete card.dataset.playerId;
    view.signature = '';
    return;
  }
  const score = player.score;
  const signature = JSON.stringify([player.id, player.slot, player.skin, player.name, player.ready, player.connected, score, player.lives, player.wins]);
  if (signature === view.signature) return;
  view.signature = signature;
  card.dataset.playerId = player.id;
  card.dataset.slot = player.slot;
  card.dataset.skin = player.skin;
  card.dataset.score = String(score);
  card.dataset.ready = String(player.ready);
  card.querySelector('strong').textContent = player.name + (isLocal ? ' (YOU)' : ' · Opponent') + ' · ' + skins.find(({ id }) => id === player.skin).name;
  const status = !player.connected ? 'Disconnected' : player.lives === 0 ? 'Eliminated' : player.ready ? 'Ready' : 'Not ready';
  card.querySelector('span').textContent = `${score} pts · ${player.lives} lives · ${player.wins} wins · ${status}`;
}

function frame(now) {
  if (closed) return;
  const dt = Math.min(250, now - lastTime); lastTime = now;
  if (session) {
    session.frame(dt, input());
    const { round, phase, players } = game.state;
    for (const view of views) {
      const runner = players.find(({ id }) => (id === session.localId) === view.isLocal);
      updateRunnerView(view, runner);
      if (!runner) continue;
      const options = {
        round, dt, elapsedMs: game.state.elapsedMs, racing: phase === 'racing',
        useLocalEffects: !session.isHost && !session.waitingForHost,
      };
      if (session.motion && view.isLocal) {
        session.motion.drawLocal(view.renderer, runner, options);
      } else {
        const world = session.motion?.remote ?? game.worlds.get(runner.id);
        view.renderer.draw(world, runner, options);
      }
    }
    updateInterface();
  }
  requestAnimationFrame(frame);
}
window.addEventListener('pagehide', () => { closed = true; session?.close(); stopAudio?.(); audio.stopBgm(); });
window.addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });
connect(connection ? null : new URL(location.href).searchParams.get('room')).catch(error => {
  element('status').textContent = error.message;
  element('connection').textContent = 'Reload to reconnect';
});
requestAnimationFrame(frame);
