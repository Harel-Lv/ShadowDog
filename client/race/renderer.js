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

  draw(game, session, dt) {
    const ctx = this.context;
    ctx.clearRect(0, 0, FIELD.width, FIELD.height);
    const local = game.state.players.find((player) => player.id === session.localId);
    const world = local && game.worlds.get(local.id);
    if (!world) return;
    if (this.previousWorld !== world || this.previousRound !== game.state.round) {
      this.previousWorld = world;
      this.previousRound = game.state.round;
      this.previousAction = null;
      this.effectTimer = 0;
    }
    if (!session.isHost && !session.waitingForHost && game.state.phase === 'racing' && local.lives > 0) {
      this.updatePeerEffects(world, local.action, dt);
    }
    this.previousAction = local.action;
    world.draw(ctx, { showEndMessage: false, drawCourse: (context) => this.drawFinish(context, world, local.distance) });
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

  drawFinish(ctx, world, distance) {
    const x = world.player.width * 0.5 + (FIELD.target - distance) * 60;
    if (x >= FIELD.width) return;
    const ground = FIELD.height - world.groundMargin;
    for (let row = 0; row < 12; row++) {
      for (let column = 0; column < 2; column++) {
        ctx.fillStyle = (row + column) % 2 ? '#101010' : '#fff';
        ctx.fillRect(x - 8 + column * 8, ground - 96 + row * 8, 8, 8);
      }
    }
  }
}
