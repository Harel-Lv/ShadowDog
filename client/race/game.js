import { ROUND_MS, STEP_MS, inputMask, stepCompetition } from './rules.js';
import { skins, validSkin } from '../skins.js';
import { VIEWPORT } from '../runner-world.js';
import { createWorld, captureWorld, restoreWorld, validWorld } from './world.js';

export const SERIES_WINS = 2;
export const seriesWinner = (state) => state.players.find((player) => player.wins >= SERIES_WINS);

export const FIELD = { ...VIEWPORT, maxPlayers: 2 };
const STEP = STEP_MS;
const clone = (value) => JSON.parse(JSON.stringify(value));
const finite = (value, min, max) => Number.isFinite(value) && value >= min && value <= max;

const actions = ['sit', 'run', 'jump', 'fall', 'roll', 'dive', 'hit'];

export class RaceGame {
  constructor(seed = 1) {
    this.state = {
      disconnectMs: 0, version: 3, round: 1, seed: seed >>> 0, phase: 'waiting', tick: 0,
      countdownMs: 3000, elapsedMs: 0, players: [], winners: [], reason: '',
    };
    this.worlds = new Map();
    this.replays = new Map();
  }

  addRunner(player, slot) {
    const world = createWorld(this.state.seed, slot);
    this.worlds.set(player.id, world);
    this.replays.set(player.id, []);
    const preferred = slot === 0 ? 'player' : 'player-silver';
    const free = id => !this.state.players.some(runner => runner.slot !== slot && runner.skin === id);
    return {
      id: player.id, name: String(player.name || 'Player').slice(0, 32), slot,
      skin: free(preferred) ? preferred : skins.find(skin => free(skin.id)).id,
      connected: true, ready: false, distance: 0, lives: 5, score: 0, wins: 0,
      action: 'sit', world: captureWorld(world),
    };
  }

  setRoster(roster) {
    const ids = new Set(roster.slice(0, FIELD.maxPlayers).map((player) => player.id));
    for (const player of this.state.players) {
      player.connected = ids.has(player.id);
      if (!player.connected && this.state.phase === 'waiting') player.ready = false;
    }
    const hasNewOpponent = this.state.players.length > 0 && roster.slice(0, FIELD.maxPlayers).some(
      (player) => !this.state.players.some((existing) => existing.id === player.id));
    if (hasNewOpponent && this.state.phase === 'waiting') {
      for (const player of this.state.players) { player.wins = 0; player.ready = false; }
    }
    for (const player of roster.slice(0, FIELD.maxPlayers)) {
      const existing = this.state.players.find((entry) => entry.id === player.id);
      if (existing) { existing.name = String(player.name || 'Player').slice(0, 32); existing.connected = true; }
      else if (this.state.players.length < FIELD.maxPlayers) {
        const slot = [0, 1].find((value) => !this.state.players.some((entry) => entry.slot === value));
        this.state.players.push(this.addRunner(player, slot));
      } else if (this.state.phase === 'waiting') {
        const index = this.state.players.findIndex((entry) => !entry.connected);
        if (index >= 0) {
          for (const runner of this.state.players) runner.wins = 0;
          const replaced = this.state.players[index];
          this.worlds.delete(replaced.id);
          this.state.players[index] = this.addRunner(player, replaced.slot);
        }
      }
    }
  }

  markLeft(id) {
    const player = this.state.players.find((entry) => entry.id === id);
    if (player) { player.connected = false; player.ready = false; }
  }

  selectSkin(id, skin) {
    const player = this.state.players.find((entry) => entry.id === id && entry.connected);
    if (this.state.phase !== 'waiting' || !player || player.ready || !validSkin(skin)) return;
    if (this.state.players.some(other => other.id !== id && other.skin === skin)) return;
    player.skin = skin;
  }

  ready(id) {
    const player = this.state.players.find((entry) => entry.id === id && entry.connected);
    if (player && this.state.phase === 'waiting') player.ready = true;
  }

  beginIfReady() {
    const players = this.state.players.filter((player) => player.connected);
    if (this.state.phase === 'waiting' && players.length === 2 && players.every((player) => player.ready)) {
      this.state.phase = 'countdown';
      return true;
    }
    return false;
  }

  newRound() {
    const previous = this.state;
    const next = new RaceGame(previous.seed);
    next.state.round = previous.round + 1;
    const completed = Boolean(seriesWinner(previous));
    next.state.players = previous.players.map((player) => {
      const fresh = next.addRunner(player, player.slot);
      fresh.wins = completed ? 0 : player.wins;
      fresh.skin = player.skin;
      fresh.connected = player.connected;
      return fresh;
    });
    this.state = next.state;
    this.worlds = next.worlds;
    this.replays = next.replays;
  }

  finish(ids, reason) {
    if (this.state.phase === 'finished') return;
    this.state.phase = 'finished';
    this.state.winners = ids;
    this.state.reason = reason;
    if (ids.length === 1) {
      const winner = this.state.players.find((player) => player.id === ids[0]);
      if (winner) winner.wins++;
    }
  }

  advanceDisconnect(elapsedMs) {
    const state = this.state;
    if (state.phase !== 'racing' || state.players.every((player) => player.connected)) return;
    state.disconnectMs = Math.min(10000, (state.disconnectMs ?? 0) + Math.max(0, elapsedMs));
    if (state.disconnectMs >= 10000) {
      this.finish(state.players.filter((player) => player.connected && player.lives > 0).map((player) => player.id), 'disconnect');
    }
  }

  step(inputs = {}) {
    const state = this.state;
    state.tick++;
    if (state.phase === 'countdown') {
      // Cancel a pre-race start if someone leaves; never race an absent opponent.
      if (state.players.filter((player) => player.connected).length < 2) {
        state.phase = 'waiting'; state.countdownMs = 3000;
        for (const player of state.players) player.ready = false;
        return;
      }
      state.countdownMs = Math.max(0, state.countdownMs - STEP);
      if (state.countdownMs <= 0) state.phase = 'racing';
      return;
    }
    if (state.phase !== 'racing') return;
    if (state.players.some((player) => !player.connected)) {
      return;
    }
    state.disconnectMs = 0;
    state.elapsedMs += STEP;
    for (const player of state.players) {
      if (player.lives > 0) this.stepPlayer(player, inputs[player.id] || {});
    }
    if (state.elapsedMs + 0.001 >= ROUND_MS || state.players.every((player) => player.lives === 0)) {
      state.elapsedMs = Math.min(ROUND_MS, state.elapsedMs);
      const best = Math.max(...state.players.map((player) => player.score));
      this.finish(state.players.filter((player) => player.score === best).map((player) => player.id), 'points');
    }
  }

  stepPlayer(player, input) {
    const world = this.worlds.get(player.id);
    const mask = inputMask(input);
    const replay = this.replays.get(player.id);
    if (replay) {
      const last = replay.at(-1);
      if (last?.[0] === mask) last[1]++;
      else replay.push([mask, 1]);
    }
    stepCompetition(world, mask);
    player.distance = world.distance;
    player.lives = Math.max(0, world.lives);
    player.score = world.points;
    player.action = actions[world.player.states.indexOf(world.player.currentState)];
    player.world = captureWorld(world);
  }

  snapshot() { return clone(this.state); }

  applySnapshot(state) {
    if (!validSnapshot(state)) return false;
    this.state = clone(state);
    this.replays = new Map();
    const worlds = new Map();
    for (const player of this.state.players) {
      const world = this.worlds.get(player.id) ?? createWorld(state.seed, player.slot);
      if (this.worldRound !== state.round) world.particles = [];
      restoreWorld(world, player);
      worlds.set(player.id, world);
    }
    this.worlds = worlds;
    this.worldRound = state.round;
    return true;
  }
}

function validSnapshot(state) {
  if (!state || state.version !== 3 || !Number.isInteger(state.round) || state.round < 1 ||
      !Number.isInteger(state.tick) || state.tick < 0 || !Number.isInteger(state.seed) ||
      !['waiting', 'countdown', 'racing', 'finished'].includes(state.phase) ||
      !finite(state.countdownMs, 0, 3000) || !finite(state.elapsedMs, 0, Number.MAX_SAFE_INTEGER) ||
      !Array.isArray(state.players) || state.players.length > 2 || !Array.isArray(state.winners) ||
      !['', 'points', 'disconnect'].includes(state.reason)) return false;
  if (state.disconnectMs !== undefined && !finite(state.disconnectMs, 0, 10000)) return false;
  if (state.players.length === 2 && state.players[0]?.skin === state.players[1]?.skin) return false;
  const ids = new Set();
  const slots = new Set();
  for (const player of state.players) {
    if (!player || !validSkin(player.skin) || typeof player.id !== 'string' || player.id.length > 128 || ids.has(player.id) ||
        typeof player.name !== 'string' || player.name.length > 32 || ![0, 1].includes(player.slot) || slots.has(player.slot) ||
        typeof player.connected !== 'boolean' || typeof player.ready !== 'boolean' ||
        !finite(player.distance, 0, 2000) ||
        !Number.isInteger(player.lives) || !finite(player.lives, 0, 5) ||
        !Number.isSafeInteger(player.score) || player.score < 0 ||
        !Number.isInteger(player.wins) || !finite(player.wins, 0, 1e6) ||
        !actions.includes(player.action) || !validWorld(player.world)) return false;
    ids.add(player.id); slots.add(player.slot);
  }
  return state.winners.length <= 2 && state.winners.every((id) => ids.has(id));
}
