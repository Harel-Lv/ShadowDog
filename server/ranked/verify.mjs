import { createWorld } from '../../client/race/world.js';
import { ROUND_MS, STEP_MS, stepCompetition } from '../../client/race/rules.js';

export function verifyReplay(seed, replay) {
  if (!Number.isInteger(seed) || seed < 0 || seed > 0xffffffff ||
      !Array.isArray(replay) || replay.length > 5400) throw Error('Invalid replay');
  let ticks = 0;
  const world = createWorld(seed, 0);
  world.maxParticles = 0;
  for (const entry of replay) {
    if (!Array.isArray(entry) || entry.length !== 2 ||
        !Number.isInteger(entry[0]) || entry[0] < 0 || entry[0] > 31 ||
        !Number.isInteger(entry[1]) || entry[1] < 1 || entry[1] > 5400) throw Error('Invalid replay');
    for (let i = 0; i < entry[1]; i++) {
      if (world.lives <= 0 || ticks >= ROUND_MS / STEP_MS) throw Error('Replay continues after completion');
      stepCompetition(world, entry[0]);
      ticks++;
    }
  }
  if (world.lives > 0 && ticks < 5400) throw Error('Incomplete replay');
  return { score: world.points, durationMs: ticks * STEP_MS };
}
