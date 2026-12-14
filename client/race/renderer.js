import { FIELD } from './game.js';

const sprites = { run: [3, 7], jump: [1, 7], fall: [2, 7], roll: [6, 7], hit: [4, 11] };
const colors = ['#52ead2', '#ffbf6b'];

export class RaceRenderer {
  constructor(canvas) {
    this.canvas = canvas;
    this.context = canvas.getContext('2d');
    this.visual = new Map();
    this.lastRound = null;
    this.playerSprites = [
      document.getElementById('player'),
      document.getElementById('player-silver'),
    ];
    this.images = Object.fromEntries(['layer1', 'layer2', 'layer3', 'layer4', 'layer5', 'enemy_plant', 'enemy_fly', 'enemy_spider', 'fire'].map((id) => [id, document.getElementById(id)]));
    canvas.width = FIELD.width;
    canvas.height = FIELD.height * 2;
  }

  draw(game, session, dt) {
    const ctx = this.context;
    const state = game.state;
    if (this.lastRound !== state.round) { this.visual.clear(); this.lastRound = state.round; }
    ctx.fillStyle = '#0a1019'; ctx.fillRect(0, 0, this.canvas.width, this.canvas.height);
    for (let slot = 0; slot < 2; slot++) {
      const player = state.players.find((entry) => entry.slot === slot);
      ctx.save();
      ctx.translate(0, slot * FIELD.height);
      ctx.beginPath(); ctx.rect(0, 0, FIELD.width, FIELD.height); ctx.clip();
      if (!player) {
        ctx.fillStyle = '#b4c6d7'; ctx.font = '24px system-ui'; ctx.textAlign = 'center';
        ctx.fillText('Waiting for a second runner…', FIELD.width / 2, FIELD.height / 2);
        ctx.restore(); continue;
      }
      let visual = this.visual.get(player.id);
      if (!visual) { visual = { distance: player.distance, y: player.y }; this.visual.set(player.id, visual); }
      const blend = session.isHost || session.waitingForHost ? 1 : 1 - Math.exp(-dt / 45);
      // Render correction only; a peer never runs collision/score simulation.
      visual.distance += (player.distance - visual.distance) * blend;
      visual.y += (player.y - visual.y) * blend;
      for (let layer = 1; layer <= 5; layer++) {
        const image = this.images['layer' + layer];
        const offset = (visual.distance * (layer - 1) * 6) % FIELD.width;
        ctx.drawImage(image, -offset, 0, FIELD.width, FIELD.height);
        ctx.drawImage(image, FIELD.width - offset, 0, FIELD.width, FIELD.height);
      }
      ctx.fillStyle = '#111923'; ctx.fillRect(0, FIELD.ground, FIELD.width, FIELD.height - FIELD.ground);
      ctx.fillStyle = colors[slot]; ctx.fillRect(0, FIELD.ground, FIELD.width, 3);
      for (const obstacle of game.obstacles) {
        const x = 130 + (obstacle.z - visual.distance) * 16;
        if (x < -130 || x > FIELD.width + 100 || player.cleared.includes(obstacle.id)) continue;
        const id = obstacle.kind === 0 ? 'enemy_plant' : obstacle.kind === 1 ? 'enemy_fly' : 'enemy_spider';
        const width = obstacle.kind === 2 ? 120 : 60;
        const height = obstacle.kind === 0 ? 87 : obstacle.kind === 1 ? 40 : 144;
        const y = obstacle.kind === 1 ? FIELD.ground - 170 : FIELD.ground - height;
        const frames = obstacle.kind === 0 ? 2 : 6;
        const frame = Math.floor(state.elapsedMs / 70) % frames;
        ctx.drawImage(this.images[id], frame * width, 0, width, height, x, y, width, height);
      }
      ctx.globalAlpha = player.connected && player.lives > 0 ? 1 : 0.35;
      if (player.invulnMs > 0 && Math.floor(player.frameTime / 100) % 2) ctx.globalAlpha *= 0.5;
      const [row, count] = sprites[player.action];
      const frame = Math.floor(player.frameTime / 50) % count;
      ctx.save(); ctx.shadowColor = colors[slot]; ctx.shadowBlur = 12;
      ctx.drawImage(this.playerSprites[slot], frame * 100, row * 91.3, 100, 91.3, 100, visual.y, 100, 91.3);
      ctx.restore(); ctx.globalAlpha = 1;
      if (player.action === 'roll') ctx.drawImage(this.images.fire, 83, visual.y + 20, 45, 45);
      ctx.fillStyle = '#07121dcc'; ctx.fillRect(0, 0, FIELD.width, 40);
      ctx.textAlign = 'left'; ctx.fillStyle = colors[slot]; ctx.font = 'bold 19px system-ui';
      ctx.fillText(`${player.name}${player.id === session.localId ? ' · YOU' : ''}`, 15, 27);
      ctx.textAlign = 'right'; ctx.fillStyle = '#fff'; ctx.font = '17px system-ui';
      ctx.fillText(`${Math.floor(player.distance)} / ${FIELD.target} m   ·   ${player.lives} lives`, FIELD.width - 16, 27);
      ctx.fillStyle = '#142c3d'; ctx.fillRect(220, FIELD.ground + 20, FIELD.width - 240, 7);
      ctx.fillStyle = colors[slot]; ctx.fillRect(220, FIELD.ground + 20, (FIELD.width - 240) * player.distance / FIELD.target, 7);
      ctx.fillStyle = '#ddd'; ctx.textAlign = 'left'; ctx.font = '14px system-ui';
      ctx.fillText(`Energy ${Math.ceil(player.stamina)}% · ${player.score} hits`, 16, FIELD.ground + 28);
      if (!player.connected || player.lives <= 0) {
        ctx.textAlign = 'center'; ctx.font = 'bold 22px system-ui';
        ctx.fillText(!player.connected ? 'Disconnected — position saved' : 'Out of lives — watching the race', FIELD.width / 2, FIELD.height / 2);
      }
      ctx.restore();
    }
  }
}
