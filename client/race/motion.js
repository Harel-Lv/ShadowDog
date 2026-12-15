import { createWorld, restoreWorld } from './world.js';
import { STEP_MS, inputMask, stepCompetition } from './rules.js';

const mix = (a, b, fraction) => a + (b - a) * fraction;

// Blend only display coordinates. Animation frames and state IDs are discrete.
function blend(world, previous, fraction) {
  const dog = world.player;
  dog.x = mix(previous.dog[0], dog.x, fraction);
  dog.y = mix(previous.dog[1], dog.y, fraction);
  world.background.backgroundLayers.forEach((layer, index) => {
    let x = previous.layers[index];
    if (layer.x - x > layer.width / 2) x += layer.width;
    if (x - layer.x > layer.width / 2) x -= layer.width;
    layer.x = mix(x, layer.x, fraction);
    if (layer.x > 0) layer.x -= layer.width;
  });
  // Enemies spawn on the right and disappear on the left or on impact.
  const available = previous.enemies.slice();
  for (const enemy of world.enemies) {
    const index = available.findIndex(([kind, x]) =>
      kind === enemy.kind && x >= enemy.x && x - enemy.x < world.width);
    if (index < 0) continue;
    const [, x, y] = available.splice(index, 1)[0];
    enemy.x = mix(x, enemy.x, fraction);
    enemy.y = mix(y, enemy.y, fraction);
  }
}

export class PeerMotion {
  constructor() {
    this.inputs = [];
    this.samples = [];
    this.remainder = 0;
    this.age = 0;
  }

  snapshot(state, id, acknowledged) {
    const local = state.players.find(player => player.id === id);
    const other = state.players.find(player => player.id !== id);
    if (!this.local) {
      this.local = createWorld(state.seed, local.slot);
      this.local.predicting = true;
      this.remote = createWorld(state.seed, other.slot);
      this.round = state.round;
      this.opponent = other.id;
      this.cursor = state.elapsedMs;
    }
    this.age = 0;
    const last = this.samples.at(-1);
    if (!last || state.elapsedMs > last.time) {
      this.samples.push({ time: state.elapsedMs, runner: other });
    }
    this.inputs = this.inputs.filter(entry => entry.sequence > acknowledged);
    const distance = this.local.distance + (this.distanceError || 0);
    const before = this.local.player;
    const x = before.x + (this.offsetX || 0);
    const y = before.y + (this.offsetY || 0);
    restoreWorld(this.local, local);
    // Keep particles out of replay so corrections cannot multiply effects.
    const particles = this.local.particles;
    this.local.particles = [];
    for (const entry of this.inputs) stepCompetition(this.local, entry.mask);
    this.local.particles = particles;
    this.distanceError = last ? distance - this.local.distance : 0;
    this.offsetX = last && local.lives ? x - before.x : 0;
    this.offsetY = last && local.lives ? y - before.y : 0;
  }

  advance(dt, input, sequence) {
    this.age += dt;
    if (this.age > 500) return;
    this.remainder += dt;
    const mask = inputMask(input);
    while (this.remainder >= STEP_MS) {
      this.remainder -= STEP_MS;
      this.inputs.push({ sequence, mask });
      if (this.inputs.length > 60) this.inputs.shift();
      stepCompetition(this.local, mask);
    }
    const decay = Math.exp(-dt / 70);
    this.distanceError *= decay;
    this.offsetX *= decay;
    this.offsetY *= decay;

    const latest = this.samples.at(-1);
    const gap = latest.time - (this.samples.at(-2)?.time ?? latest.time);
    const delay = Math.min(450, Math.max(50, gap * 1.15));
    const rate = Math.max(0.6, Math.min(1.3, 1 + (latest.time - this.cursor - delay) / 250));
    this.cursor = Math.min(latest.time, this.cursor + dt * rate);
    while (this.samples.length > 2 && this.samples[1].time <= this.cursor) this.samples.shift();
    const [a, b] = this.samples;
    restoreWorld(this.remote, (b ?? a).runner);
    if (b) blend(this.remote, a.runner.world, (this.cursor - a.time) / (b.time - a.time));
  }

  drawLocal(renderer, runner, options) {
    const world = this.local;
    const { x, y } = world.player;
    const layers = world.background.backgroundLayers;
    const original = layers.map(layer => layer.x);
    // RunnerWorld integrates distance in seconds and scrolls in 60 Hz ticks.
    const scroll = this.distanceError * 60;
    for (const layer of layers) {
      layer.x = (layer.x - scroll * layer.speedModifier) % layer.width;
      if (layer.x > 0) layer.x -= layer.width;
    }
    for (const enemy of world.enemies) enemy.x -= scroll;
    world.player.x += this.offsetX;
    world.player.y += this.offsetY;
    const predictedPoints = world.points;
    world.points = runner.score;
    try {
      renderer.draw(world, runner, { ...options, useLocalEffects: false });
    } finally {
      Object.assign(world.player, { x, y });
      world.points = predictedPoints;
      layers.forEach((layer, index) => { layer.x = original[index]; });
      for (const enemy of world.enemies) enemy.x += scroll;
    }
  }
}
