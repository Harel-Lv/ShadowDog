import { FIELD } from './game.js';
import { Dust, Fire, Splash } from '../particles.js';

export class RaceRenderer {
  constructor(canvas) {
    this.canvas = canvas;
    this.context = canvas.getContext('2d');
    canvas.width = FIELD.width;
    canvas.height = FIELD.height;
    this.previousWorld = null;
    this.previousAction = null;
    this.effectTimer = 0;
  }

  draw(world, runner, { round, racing, useLocalEffects, dt, elapsedMs }) {
    const ctx = this.context;
    ctx.clearRect(0, 0, FIELD.width, FIELD.height);
    if (!world) return;
    world.player.image = world.image(runner.skin);
    if (this.previousWorld !== world || this.previousRound !== round) {
      this.previousWorld = world;
      this.previousRound = round;
      this.previousAction = null;
      this.effectTimer = 0;
    }
    if (useLocalEffects && racing && runner.connected && runner.lives > 0) {
      this.updatePeerEffects(world, runner.action, dt);
    }
    this.previousAction = runner.action;
    world.roundElapsedMs = elapsedMs;
    world.draw(ctx, { showEndMessage: false });
  }

  updatePeerEffects(world, action, dt) {
    const step = Math.min(dt, 50);
    const dog = world.player;
    this.effectTimer -= step;
    if (this.effectTimer <= 0 && ['run', 'roll', 'dive'].includes(action)) {
      if (action === 'run') world.particles.push(new Dust(world, dog.x + dog.width * 0.5, dog.y + dog.height));
      else world.particles.push(new Fire(world, dog.x + dog.width * 0.05, dog.y + dog.height * 0.05));
      this.effectTimer = action === 'run' ? 70 : 90;
    }
    if (this.previousAction === 'roll' && action === 'run') {
      for (let i = 0; i < 8; i++) world.particles.push(new Splash(world, dog.x + dog.width * 0.5, dog.y + dog.height * 0.5));
    }
    world.frameScale = step / 16.6667;
    for (const particle of world.particles) particle.update();
    world.particles = world.particles.filter((particle) => !particle.markForDeletion).slice(-world.maxParticles);
  }

}
