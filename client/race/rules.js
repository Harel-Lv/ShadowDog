export const ROUND_MS = 90000;
export const RULES_VERSION = 'points-v1';
export const controlKeys = { brake: 'ArrowLeft', run: 'ArrowRight', jump: 'ArrowUp', dive: 'ArrowDown', roll: 'Enter' };
export const STEP_MS = 1000 / 60;
export function inputMask(input) {
  return Object.keys(controlKeys).reduce((mask, action, index) => mask | (input[action] ? 1 << index : 0), 0);
}
export function stepCompetition(world, mask) {
  if (world.lives <= 0) return;
  if (world.speed > 0) world.movementMs += STEP_MS;
  const keys = Object.values(controlKeys).filter((key, index) => mask & (1 << index));
  world.update(STEP_MS, keys);
  world.points = Math.floor((world.movementMs + 0.00001) / 1000) * 10 + world.score * 25;
}
