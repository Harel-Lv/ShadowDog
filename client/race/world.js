import { RunnerWorld, VIEWPORT, applyDifficulty } from '../runner-world.js';
import { GroundEnemy, ClimbingEnemy, FlyingEnemy } from '../enemies/enemies.js';
import { Collision } from '../Collision.js';

const enemyTypes = [GroundEnemy, ClimbingEnemy, FlyingEnemy];
const worldFields = ['speed', 'maxSpeed', 'time', 'difficultyTimer', 'enemyTimer', 'enemyInterval', 'hitFreezeTimer', 'invulnTimer', 'movementMs', 'score', 'points'];
const dogFields = ['x', 'y', 'vy', 'speed', 'frameX', 'frameY', 'maxFrame', 'frameTimer', 'stamina'];
const enemyFields = ['x', 'y', 'speedY', 'frameX', 'frameTimer'];
const collisionFields = ['x', 'y', 'frameX', 'frameTimer'];
const read = (object, fields) => fields.map((field) => object[field]);
const write = (object, fields, values) => fields.forEach((field, index) => { object[field] = values[index]; });

export function createWorld(seed, slot) {
  let randomState = seed >>> 0;
  const world = new RunnerWorld(VIEWPORT.width, VIEWPORT.height, {
    playerImage: slot === 0 ? 'player' : 'player-silver',
    random: () => {
      randomState = (Math.imul(randomState, 1664525) + 1013904223) >>> 0;
      return randomState / 4294967296;
    },
  });
  applyDifficulty(world, 'hard');
  world.maxtime = null;
  world.targetDistance = Number.MAX_SAFE_INTEGER;
  world.competition = true;
  world.movementMs = 0;
  world.points = 0;
  world.randomState = () => randomState;
  world.restoreRandomState = (value) => { randomState = value; };
  return world;
}

export function captureWorld(world) {
  return {
    random: world.randomState(),
    clock: read(world, worldFields),
    dog: [...read(world.player, dogFields), world.player.states.indexOf(world.player.currentState)],
    layers: world.background.backgroundLayers.map((layer) => layer.x),
    enemies: world.enemies.map((enemy) => [
      enemyTypes.indexOf(enemy.constructor), ...read(enemy, enemyFields), enemy.angle ?? 0, enemy.angleSpeed ?? 0,
    ]),
    collisions: world.collision.map((collision) => read(collision, collisionFields)),
  };
}

export function restoreWorld(world, runner) {
  const { clock, dog, layers, enemies, collisions, random } = runner.world;
  write(world, worldFields, clock);
  write(world.player, dogFields, dog);
  world.player.currentState = world.player.states[dog[dogFields.length]];
  world.background.backgroundLayers.forEach((layer, index) => { layer.x = layers[index]; });
  world.enemies = enemies.map(([kind, ...values]) => {
    const enemy = new enemyTypes[kind](world);
    enemy.kind = kind;
    write(enemy, enemyFields, values);
    if (kind === 2) [enemy.angle, enemy.angleSpeed] = values.slice(enemyFields.length);
    return enemy;
  });
  world.collision = collisions.map((values) => {
    const collision = new Collision(world, 0, 0);
    write(collision, collisionFields, values);
    return collision;
  });
  world.restoreRandomState(random);
  world.distance = runner.distance;
  world.lives = runner.lives;
  world.gameOver = runner.lives === 0;
}

const numericRow = (row, length) => Array.isArray(row) && row.length === length &&
  row.every((value) => Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER);

export function validWorld(world) {
  return world && Number.isInteger(world.random) && world.random >= 0 && world.random <= 0xffffffff &&
    numericRow(world.clock, worldFields.length) && numericRow(world.dog, dogFields.length + 1) &&
    [0, 1, 2, 3, 4, 5, 6].includes(world.dog[dogFields.length]) &&
    world.dog[8] >= 0 && world.dog[8] <= 100 &&
    numericRow(world.layers, 5) &&
    Array.isArray(world.enemies) && world.enemies.length <= 12 &&
    world.enemies.every((row) => numericRow(row, enemyFields.length + 3) && [0, 1, 2].includes(row[0])) &&
    Array.isArray(world.collisions) && world.collisions.length <= 32 &&
    world.collisions.every((row) => numericRow(row, collisionFields.length));
}
