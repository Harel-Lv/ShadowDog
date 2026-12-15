import test from 'node:test';
import assert from 'node:assert/strict';
import { ROUND_MS, STEP_MS } from '../client/race/rules.js';
import { RaceGame } from '../client/race/game.js';
import { RaceSession } from '../client/race/network.js';

const roster = [{ id: 'a', name: 'Harel' }, { id: 'b', name: 'Friend' }];
function racingGame() {
  const game = new RaceGame(123);
  game.setRoster(roster); game.ready('a'); game.ready('b'); game.beginIfReady();
  while (game.state.phase === 'countdown') game.step();
  return game;
}

test('requires two ready runners and cancels countdown on departure', () => {
  const game = new RaceGame(); game.setRoster(roster); game.ready('a');
  assert.equal(game.beginIfReady(), false);
  game.ready('b'); assert.equal(game.beginIfReady(), true);
  game.markLeft('a'); game.step();
  assert.equal(game.state.phase, 'waiting');
  assert.equal(game.state.players[1].ready, false);
});

test('both runners use the singleplayer Hard world and its movement states', () => {
  const game = racingGame();
  const a = game.worlds.get('a');
  const b = game.worlds.get('b');
  assert.deepEqual([a.width, a.height, a.difficulty, a.targetDistance], [500, 500, 'hard', Number.MAX_SAFE_INTEGER]);
  a.speed = b.speed = 4;
  a.addEnemy(); b.addEnemy();
  assert.deepEqual(a.enemies.map((enemy) => [enemy.constructor.name, enemy.y]), b.enemies.map((enemy) => [enemy.constructor.name, enemy.y]));
  game.step({ a: { run: true }, b: { run: true } });
  game.step({ a: { dive: true }, b: { jump: true } });
  assert.deepEqual(game.state.players.map((player) => player.action), ['sit', 'jump']);
  game.step({ b: { dive: true } });
  assert.equal(game.state.players[1].action, 'dive');
  game.step({ a: { roll: true } });
  assert.equal(game.state.players[0].action, 'roll');
  assert.ok(a.player.stamina < 100);
});

test('snapshot resumes byte-identical simulation after host promotion, including pending hits and obstacle history', () => {
  const original = racingGame();
  original.step({ a: { run: true }, b: { run: true } });
  for (let i = 0; i < 140; i++) original.step({ a: { roll: i % 20 < 10, jump: i % 45 === 0 } });
  const promoted = new RaceGame();
  assert.equal(promoted.applySnapshot(original.snapshot()), true);
  for (let i = 0; i < 180; i++) { original.step({ b: { run: true } }); promoted.step({ b: { run: true } }); }
  assert.deepEqual(promoted.snapshot(), original.snapshot());
});

test('points decide the round at 90 seconds or after both runners fall', () => {
  const game = racingGame();
  game.step({ a: { run: true }, b: { run: true } });
  game.state.players[0].lives = 0;
  game.state.players[0].score = 250;
  game.step({b:{run:true}});
  assert.equal(game.state.phase, 'racing');
  game.state.elapsedMs = ROUND_MS - STEP_MS;
  game.step();
  assert.deepEqual(game.state.winners, ['a']);
  assert.equal(game.state.reason, 'points');
  game.newRound();
  assert.equal(game.state.round, 2);
  assert.equal(game.state.players[0].wins, 1);
  game.state.phase = 'racing';
  game.state.players.forEach(player => {player.lives = 0; player.score = 30;});
  game.step();
  assert.deepEqual(game.state.winners, ['a', 'b']);
  assert.deepEqual(game.state.players.map(p => p.wins), [1, 0]);
});

test('rejoin keeps health/progress and a replacement waits until a round boundary', () => {
  const game = racingGame();
  game.state.players[1].distance = 80; game.state.players[1].lives = 2;
  game.setRoster([roster[0]]); game.setRoster(roster);
  assert.equal(game.state.players[1].distance, 80); assert.equal(game.state.players[1].lives, 2);
  game.setRoster([roster[0], { id: 'c', name: 'New' }]);
  assert.equal(game.state.players.some((player) => player.id === 'c'), false);
  game.finish(['a'], 'points'); game.newRound(); game.setRoster([roster[0], { id: 'c', name: 'New' }]);
  assert.equal(new Set(game.state.players.map((player) => player.slot)).size, 2);
});

test('malformed or oversized snapshots cannot replace live state', () => {
  const game = racingGame(); const before = game.snapshot();
  const broken = game.snapshot(); broken.players[0].world.dog[1] = NaN;
  assert.equal(game.applySnapshot(broken), false);
  const duplicate = game.snapshot(); duplicate.players[1].id = 'a';
  assert.equal(game.applySnapshot(duplicate), false);
  assert.deepEqual(game.snapshot(), before);
});

function fakeSdk(host = false) {
  const handlers = {};
  const context = { isHost: host, localPlayer: host ? roster[0] : roster[1], players: roster, lobby: { hostId: 'a', players: roster } };
  const sdk = { context, handlers, sent: [], getContext: () => context, sendPacket: (packet) => sdk.sent.push(packet), sendEvent: () => {}, disconnect: () => {} };
  for (const method of ['onPacket', 'onEvent', 'onLobbyUpdated', 'onPlayerJoined', 'onPlayerLeft', 'onDisconnected', 'onReconnected']) {
    sdk[method] = (...args) => { const fn = args.at(-1); handlers[method === 'onEvent' ? args[0] : method] = fn; return () => {}; };
  }
  return sdk;
}

test('peers reject forged host snapshots, duplicate sequences and stale-host frames after promotion', () => {
  const sdk = fakeSdk(); const game = new RaceGame(); const network = new RaceSession(sdk, game, () => 100);
  const state = racingGame().snapshot();
  const packet = { version: 1, type: 'STATE', hostId: 'a', sequence: 10, state };
  network.acceptState(packet, 'b'); assert.equal(network.receivedState, false);
  network.acceptState(packet, 'a'); assert.equal(network.receivedState, true);
  const tick = game.state.tick;
  network.acceptState({ ...packet, sequence: 9, state: { ...state, tick: tick + 20 } }, 'a');
  assert.equal(game.state.tick, tick);
  sdk.context.isHost = true; sdk.context.lobby.hostId = 'b'; sdk.context.players = [roster[1]]; sdk.context.lobby.players = [roster[1]];
  network.refreshContext();
  network.acceptState({ ...packet, sequence: 100 }, 'a');
  assert.equal(game.state.tick, tick); assert.equal(network.migrations, 1);
});

test('input identity comes from sender, old packets expire and a closed session never sends', () => {
  let now = 0;
  const sdk = fakeSdk(true); const game = racingGame(); const network = new RaceSession(sdk, game, () => now);
  network.receive({ version: 1, type: 'INPUT', round: 1, sequence: 1, playerId: 'a', input: { roll: true } }, 'b');
  assert.equal(network.inputs.get('b').value.roll, true);
  assert.equal(network.inputs.has('a'), false);
  network.receive({ version: 1, type: 'INPUT', round: 1, sequence: 1, input: { roll: false } }, 'b');
  assert.equal(network.inputs.get('b').value.roll, true);
  now = 500; network.frame(100, {});
  assert.equal(game.state.players[1].action, 'sit');
  const count = sdk.sent.length; network.close(); network.frame(100, {}); network.broadcast();
  assert.equal(sdk.sent.length, count);
});

test('reliable readiness and snapshots carry race completion and a clean rematch to the peer', () => {
  const hostSdk = fakeSdk(true); const peerSdk = fakeSdk(false);
  const hostGame = new RaceGame(8); const peerGame = new RaceGame(8);
  let now = 0;
  const host = new RaceSession(hostSdk, hostGame, () => now);
  const peer = new RaceSession(peerSdk, peerGame, () => now);
  hostSdk.sendPacket = (packet) => peer.receive(packet, 'a');
  peerSdk.sendPacket = (packet) => host.receive(packet, 'b');
  hostSdk.sendEvent = (name, data) => {
    if (name === 'RACE_STATE') peer.acceptState(data, 'a');
  };
  peerSdk.sendEvent = (name, data) => {
    if (name === 'RACE_READY') host.handleReady('b', data.round);
  };
  const step = () => { now += 100; host.frame(100, {}); peer.frame(100, {}); };
  step(); host.ready(); peer.ready();
  for (let i = 0; i < 40; i++) step();
  assert.equal(hostGame.state.phase, 'racing'); assert.equal(peerGame.state.phase, 'racing');
  now += 100; host.frame(100, { run: true });
  hostGame.worlds.get('a').movementMs = 2000;
  hostGame.state.elapsedMs = ROUND_MS - STEP_MS;
  step();
  assert.equal(peerGame.state.phase, 'finished'); assert.deepEqual(peerGame.state.winners, ['a']);
  peer.ready();
  for (let i = 0; i < 4; i++) step();
  assert.equal(hostGame.state.round, 2); assert.equal(peerGame.state.round, 2);
  host.ready();
  for (let i = 0; i < 40; i++) step();
  assert.equal(peerGame.state.phase, 'racing'); assert.equal(peerGame.state.players[0].wins, 1);
  assert.ok(peerGame.state.players.every((player) => player.distance < 20));
});

test('skin choices are validated, locked on ready and persist through snapshots and rematches', () => {
  const game = new RaceGame();
  game.setRoster(roster);
  game.selectSkin('a', 'player-cat');
  game.selectSkin('b', 'invalid');
  game.ready('a');
  game.selectSkin('a', 'player-silver');
  assert.deepEqual(game.state.players.map((player) => player.skin), ['player-cat', 'player-silver']);
  const other = new RaceGame();
  assert.equal(other.applySnapshot(game.snapshot()), true);
  other.finish(['a'], 'points');
  other.newRound();
  assert.equal(other.state.players[0].skin, 'player-cat');
  const bad = other.snapshot();
  bad.players[0].skin = 'invalid';
  assert.equal(game.applySnapshot(bad), false);
});

test('best of three awards only sole wins and resets scores after the series', () => {
  const game = racingGame();
  game.finish(['a', 'b'], 'points');
  assert.deepEqual(game.state.players.map(p => p.wins), [0, 0]);
  game.newRound();
  game.finish(['a'], 'points');
  game.newRound();
  game.finish(['b'], 'points');
  game.newRound();
  game.finish(['a'], 'points');
  assert.deepEqual(game.state.players.map(p => p.wins), [2, 1]);
  const restored = new RaceGame();
  assert.equal(restored.applySnapshot(game.snapshot()), true);
  restored.newRound();
  assert.deepEqual(restored.state.players.map(p => p.wins), [0, 0]);
});

test('disconnect pauses simulation, reconnect resumes and timeout cannot award an absent player', () => {
  const game = racingGame();
  game.step({ a: { run: true } });
  game.markLeft('b');
  const distance = game.state.players[0].distance;
  for (let i = 0; i < 120; i++) game.step({ a: { run: true } });
  assert.equal(game.state.players[0].distance, distance);
  const promoted = new RaceGame();
  assert.equal(promoted.applySnapshot(game.snapshot()), true);
  assert.equal(promoted.state.disconnectMs, game.state.disconnectMs);
  game.setRoster(roster);
  game.step();
  assert.equal(game.state.disconnectMs, 0);
  assert.ok(game.state.players[0].distance > distance);
  game.markLeft('b');
  game.advanceDisconnect(10000);
  assert.deepEqual(game.state.winners, ['a']);
  assert.equal(game.state.reason, 'disconnect');
  assert.deepEqual(game.state.players.map(player => player.wins), [1, 0]);
});

test('a new opponent resets series scores while a returning opponent preserves them', () => {
  for (const dropBeforeRound of [true, false]) {
    const game = racingGame();
    game.finish(['a'], 'points');
    if (dropBeforeRound) game.markLeft('b');
    game.newRound();
    game.setRoster([roster[0]]);
    game.setRoster(roster);
    assert.equal(game.state.players[0].wins, 1);
    game.setRoster([roster[0], { id: 'c', name: 'New' }]);
    assert.deepEqual(game.state.players.map(player => player.wins), [0, 0]);
  }
});

test('SDK data-channel loss pauses despite an unchanged roster and cannot win by silence', async () => {
  const { createMultiGamesSDK } = await import('@multigames/sdk');
  const sdk = createMultiGamesSDK();
  sdk.context = {
    mode: 'MULTIPLAYER', sessionId: 'test', roomCode: '123456',
    localPlayer: roster[0], players: roster, isHost: true,
    lobby: { hostId: 'a', players: roster },
  };
  let now = 0;
  const game = racingGame();
  const network = new RaceSession(sdk, game, () => now);
  network.receive({version: 1, type: 'INPUT', round: 1, sequence: 40, input: {}}, 'b');
  sdk.handleWebRtcPeerDisconnected('b', 'PEER_CONNECTION_FAILED');
  now = 1600;
  network.frame(250, {run: true});
  assert.equal(game.state.players[1].connected, false);
  const distance = game.state.players[0].distance;
  now = 11600;
  network.frame(250, {run: true});
  assert.equal(game.state.players[0].distance, distance);
  assert.equal(game.state.reason, 'disconnect');
  assert.deepEqual(game.state.winners, ['a']);
});

test('a long frame gap consumes wall-clock grace and a late packet cannot undo the verdict', () => {
  let now = 0;
  const sdk = fakeSdk(true), game = racingGame();
  const network = new RaceSession(sdk, game, () => now);
  now = 30000;
  network.receive({version: 1, type: 'INPUT', round: 1, sequence: 1, input: {}}, 'b');
  assert.equal(game.state.reason, 'disconnect');
  assert.deepEqual(game.state.winners, ['a']);
});

test('restored input resumes within grace, including a restarted sequence', () => {
  let now = 0;
  const game = racingGame(), sdk = fakeSdk(true);
  const network = new RaceSession(sdk, game, () => now);
  network.receive({version: 1, type: 'INPUT', round: 1, sequence: 99, input: {}}, 'b');
  now = 1600; network.frame(250, {});
  assert.equal(game.state.players[1].connected, false);
  now = 2000;
  network.receive({version: 1, type: 'INPUT', round: 1, sequence: 1, input: {run: true}}, 'b');
  network.frame(16.7, {});
  assert.equal(game.state.players[1].connected, true);
  assert.equal(game.state.disconnectMs, 0);
  assert.equal(game.state.phase, 'racing');
});

test('roster departure grace uses wall time with one frame per second', () => {
  let now = 0;
  const game = racingGame(), sdk = fakeSdk(true);
  const network = new RaceSession(sdk, game, () => now);
  sdk.context.players = [roster[0]];
  sdk.context.lobby.players = [roster[0]];
  network.refreshContext();
  network.frame(16.7, {});
  for (let i = 0; i < 10; i++) { now += 1000; network.frame(250, {}); }
  assert.equal(game.state.reason, 'disconnect');
  assert.deepEqual(game.state.winners, ['a']);
});

test('unchanged lobby updates neither double-count nor reset grace', () => {
  let now = 0;
  const game = racingGame(), sdk = fakeSdk(true);
  const network = new RaceSession(sdk, game, () => now);
  now = 2000; network.frame(250, {});
  assert.equal(game.state.disconnectMs, 500);
  now = 4000; network.refreshContext();
  assert.equal(game.state.disconnectMs, 2500);
  now = 5000; network.refreshContext();
  assert.equal(game.state.disconnectMs, 3500);
  assert.equal(game.state.phase, 'racing');
});

test('skin reservations survive simultaneous requests and reject duplicate snapshots', () => {
  const game = new RaceGame();
  game.setRoster(roster);
  game.selectSkin('a','player-tiger');
  game.selectSkin('b','player-tiger');
  assert.deepEqual(game.state.players.map(p=>p.skin), ['player-tiger','player-silver']);
  game.selectSkin('a','player-cat');
  game.selectSkin('b','player-tiger');
  assert.deepEqual(game.state.players.map(p=>p.skin), ['player-cat','player-tiger']);
  const invalid = game.snapshot();
  invalid.players[0].skin = 'player-tiger';
  assert.equal(game.applySnapshot(invalid), false);
});

test('peer predicts between 200 ms snapshots and interpolates opponent without changing official state', async () => {
  const { PeerMotion } = await import('../client/race/motion.js');
  const game = racingGame();
  const motion = new PeerMotion();
  const first = game.snapshot();
  motion.snapshot(first, 'b', 0);
  const ground = motion.local.player.y;
  for (let tick = 1; tick <= 12; tick++) {
    motion.advance(STEP_MS, { jump: tick === 1 }, tick);
    game.step({a:{run:true}});
  }
  assert.ok(motion.local.player.y < ground - 100);
  assert.equal(game.worlds.get('b').player.y, ground);
  const second = game.snapshot();
  const frozen = JSON.stringify(second);
  motion.snapshot(second,'b',0);
  assert.ok(motion.local.player.y < ground - 100);
  const positions = [];
  for (let tick = 13; tick <= 24; tick++) {
    motion.advance(STEP_MS, {}, tick);
    positions.push(motion.remote.player.x);
  }
  assert.equal(new Set(positions).size,12);
  assert.ok(positions.every((x,i) => x > (positions[i-1] ?? 0) && x <= game.worlds.get('a').player.x));
  assert.equal(JSON.stringify(second), frozen);
  motion.snapshot(second,'b',24);
  assert.equal(motion.inputs.length, 0);
  assert.equal(motion.local.player.y, ground);
  for (let i = 0; i < 25; i++) motion.advance(STEP_MS, {}, 25);
  assert.ok(Math.abs(motion.offsetY) < 2);
});
