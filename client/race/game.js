// Pure rules/state: no DOM, renderer, SDK, or local clock dependencies.
export const FIELD = { width: 960, height: 300, ground: 255, target: 600, limitMs: 60_000, maxPlayers: 2 };
const STEP = 1000 / 60;
const clone = (value) => JSON.parse(JSON.stringify(value));
const finite = (value, min, max) => Number.isFinite(value) && value >= min && value <= max;

function course(seed) {
  let value = seed >>> 0;
  const random = () => { value = (Math.imul(value, 1664525) + 1013904223) >>> 0; return value / 4294967296; };
  return Array.from({ length: 34 }, (_, id) => ({ id, z: 35 + id * 18, kind: Math.floor(random() * 3) }));
}

function runner(player, slot) {
  return {
    id: player.id, name: String(player.name || 'Player').slice(0, 32), slot,
    connected: true, ready: false, distance: 0, y: FIELD.ground - 91.3, vy: 0,
    stamina: 100, lives: 5, score: 0, hitMs: 0, invulnMs: 0,
    action: 'run', frameTime: 0, cleared: [], wins: 0,
  };
}

export class RaceGame {
  constructor(seed = 1) {
    this.state = {
      version: 1, round: 1, seed: seed >>> 0, phase: 'waiting', tick: 0,
      countdownMs: 3000, elapsedMs: 0, players: [], winners: [], reason: '',
    };
    this.obstacles = course(this.state.seed);
  }

  setRoster(roster) {
    const ids = new Set(roster.slice(0, FIELD.maxPlayers).map((player) => player.id));
    for (const player of this.state.players) {
      player.connected = ids.has(player.id);
      if (!player.connected && this.state.phase === 'waiting') player.ready = false;
    }
    for (const player of roster.slice(0, FIELD.maxPlayers)) {
      const existing = this.state.players.find((entry) => entry.id === player.id);
      if (existing) { existing.name = String(player.name || 'Player').slice(0, 32); existing.connected = true; }
      else if (this.state.players.length < FIELD.maxPlayers) {
        const slot = [0, 1].find((value) => !this.state.players.some((entry) => entry.slot === value));
        this.state.players.push(runner(player, slot));
      } else if (this.state.phase === 'waiting' || this.state.phase === 'finished') {
        const index = this.state.players.findIndex((entry) => !entry.connected);
        if (index >= 0) this.state.players[index] = runner(player, this.state.players[index].slot);
      }
    }
  }

  markLeft(id) {
    const player = this.state.players.find((entry) => entry.id === id);
    if (player) { player.connected = false; player.ready = false; }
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
    const next = new RaceGame((previous.seed + 1) >>> 0);
    next.state.round = previous.round + 1;
    next.state.players = previous.players.filter((player) => player.connected).map((player) => {
      const fresh = runner(player, player.slot);
      fresh.wins = player.wins;
      return fresh;
    });
    this.state = next.state;
    this.obstacles = next.obstacles;
  }

  finish(ids, reason) {
    if (this.state.phase === 'finished') return;
    this.state.phase = 'finished';
    this.state.winners = ids;
    this.state.reason = reason;
    for (const player of this.state.players) if (ids.includes(player.id)) player.wins++;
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
    state.elapsedMs += STEP;
    const finishers = [];
    for (const player of state.players) {
      if (!player.connected || player.lives <= 0) continue;
      const before = player.distance;
      this.stepPlayer(player, inputs[player.id] || {});
      if (player.distance >= FIELD.target) {
        finishers.push({ id: player.id, fraction: (FIELD.target - before) / Math.max(0.001, player.distance - before) });
        player.distance = FIELD.target;
      }
    }
    if (finishers.length) {
      const first = Math.min(...finishers.map((player) => player.fraction));
      this.finish(finishers.filter((player) => Math.abs(player.fraction - first) < 0.00001).map((player) => player.id), 'finish');
    } else if (state.elapsedMs >= FIELD.limitMs || !state.players.some((player) => player.connected && player.lives > 0)) {
      const eligible = state.players.filter((player) => player.connected);
      const best = Math.max(...eligible.map((player) => player.distance));
      this.finish(eligible.filter((player) => Math.abs(player.distance - best) < 0.001).map((player) => player.id), 'distance');
    }
  }

  stepPlayer(player, input) {
    const dt = STEP / 1000;
    const groundY = FIELD.ground - 91.3;
    const grounded = player.y >= groundY;
    const frozen = player.hitMs > 0;
    player.hitMs = Math.max(0, player.hitMs - STEP);
    player.invulnMs = Math.max(0, player.invulnMs - STEP);
    if (!frozen && input.jump && grounded) player.vy = -760;
    const rolling = !frozen && input.roll === true && player.stamina > (player.action === 'roll' ? 0 : 10);
    const diving = !frozen && input.dive === true && !grounded && player.stamina > 0;
    if (diving) player.vy = Math.max(player.vy, 900);
    player.stamina = Math.max(0, Math.min(100, player.stamina + (rolling || diving ? -42 : 18) * dt));
    player.y += player.vy * dt;
    player.vy += 2100 * dt;
    if (player.y >= groundY) { player.y = groundY; player.vy = 0; }
    const speed = frozen ? 0 : rolling ? 21 : input.brake ? 7 : input.run ? 15 : 12;
    player.distance += speed * dt;
    player.action = frozen ? 'hit' : rolling || diving ? 'roll' : player.y < groundY ? (player.vy < 0 ? 'jump' : 'fall') : 'run';
    player.frameTime += STEP;
    for (const obstacle of this.obstacles) {
      if (player.cleared.includes(obstacle.id)) continue;
      const dx = (obstacle.z - player.distance) * 16;
      if (dx < -95) { player.cleared.push(obstacle.id); continue; }
      if (dx > 75 || dx < -50) continue;
      const enemyY = obstacle.kind === 0 ? FIELD.ground - 87 : obstacle.kind === 1 ? FIELD.ground - 170 : FIELD.ground - 144;
      const enemyHeight = obstacle.kind === 0 ? 87 : obstacle.kind === 1 ? 40 : 144;
      if (player.y + 75 < enemyY || player.y + 12 > enemyY + enemyHeight) continue;
      player.cleared.push(obstacle.id);
      if (rolling || diving) player.score++;
      else if (player.invulnMs <= 0) {
        player.lives--; player.hitMs = 400; player.invulnMs = 1200;
        player.action = 'hit';
      }
    }
  }

  snapshot() { return clone(this.state); }

  applySnapshot(state) {
    if (!validSnapshot(state)) return false;
    this.state = clone(state);
    this.obstacles = course(state.seed);
    return true;
  }

  resumeAsHost() {
    // All timers, course seed and per-player collision history came in the snapshot.
    for (const player of this.state.players) {
      player.y = Math.min(player.y, FIELD.ground - 91.3);
      if (player.hitMs <= 0 && player.lives > 0 && player.action === 'hit') player.action = 'run';
    }
  }
}

function validSnapshot(state) {
  if (!state || state.version !== 1 || !Number.isInteger(state.round) || state.round < 1 ||
      !Number.isInteger(state.tick) || state.tick < 0 || !Number.isInteger(state.seed) ||
      !['waiting', 'countdown', 'racing', 'finished'].includes(state.phase) ||
      !finite(state.countdownMs, 0, 3000) || !finite(state.elapsedMs, 0, FIELD.limitMs + STEP * 2) ||
      !Array.isArray(state.players) || state.players.length > 2 || !Array.isArray(state.winners) ||
      !['', 'finish', 'distance'].includes(state.reason)) return false;
  const ids = new Set();
  const slots = new Set();
  for (const player of state.players) {
    if (!player || typeof player.id !== 'string' || player.id.length > 128 || ids.has(player.id) ||
        typeof player.name !== 'string' || player.name.length > 32 || ![0, 1].includes(player.slot) || slots.has(player.slot) ||
        typeof player.connected !== 'boolean' || typeof player.ready !== 'boolean' ||
        !finite(player.distance, 0, FIELD.target) || !finite(player.y, -300, FIELD.ground - 91.3) ||
        !finite(player.vy, -800, 1200) || !finite(player.stamina, 0, 100) ||
        !Number.isInteger(player.lives) || !finite(player.lives, 0, 5) ||
        !Number.isInteger(player.score) || !finite(player.score, 0, 34) ||
        !finite(player.hitMs, 0, 400) || !finite(player.invulnMs, 0, 1200) ||
        !finite(player.frameTime, 0, FIELD.limitMs + STEP * 2) ||
        !Number.isInteger(player.wins) || !finite(player.wins, 0, 1e6) ||
        !['run', 'jump', 'fall', 'roll', 'hit'].includes(player.action) ||
        !Array.isArray(player.cleared) || player.cleared.length > 34 ||
        !player.cleared.every((id) => Number.isInteger(id) && id >= 0 && id < 34)) return false;
    ids.add(player.id); slots.add(player.slot);
  }
  return state.winners.length <= 2 && state.winners.every((id) => ids.has(id));
}
