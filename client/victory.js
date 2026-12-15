import { PLAYER_CONFIG } from './player.js';

const duration = 2200;
const colors = {
  player: '#ffda72',
  'player-silver': '#d8f7ff',
  'player-cat': '#69ffdd',
  'player-tiger': '#ff961c',
  'player-fox': '#ffb62d',
};

function sparkle(ctx, x, y, radius) {
  ctx.beginPath();
  for (let i = 0; i < 8; i++) {
    const angle = i * Math.PI / 4;
    const r = i % 2 ? radius * 0.28 : radius;
    ctx.lineTo(x + r * Math.cos(angle), y + r * Math.sin(angle));
  }
  ctx.closePath();
  ctx.fill();
}

function paint(ctx, skin, elapsed) {
  const image = document.getElementById(skin);
  const { width, height } = PLAYER_CONFIG;
  const accent = colors[skin];
  const step = Math.floor(elapsed / 75);
  const time = elapsed / duration;
  ctx.clearRect(0, 0, 180, 144);
  ctx.save();
  const halo = ctx.createRadialGradient(90, 81, 14, 90, 81, 77);
  halo.addColorStop(0, skin === 'player-silver' ? '#344966' : '#e2f4ff');
  halo.addColorStop(0.53, skin === 'player-silver' ? '#253e55' : '#a6c5d9');
  halo.addColorStop(1, '#a6c5d900');
  ctx.fillStyle = halo;
  ctx.fillRect(0, 0, 180, 144);
  ctx.fillStyle = '#10203660';
  ctx.beginPath();
  ctx.ellipse(90, 130, 45, 5, 0, 0, 2 * Math.PI);
  ctx.fill();
  ctx.fillStyle = ctx.strokeStyle = accent;
  const sprite = (row, frame, rise = 0, x = 40) =>
    ctx.drawImage(image, frame * width, row * height, width, height, x, 40 - rise, width, height);

  if (skin === 'player-tiger') {
    // Raise the muzzle for a roar, then let the rings dissipate.
    if (elapsed < 1440) sprite(8, Math.floor(elapsed / 120));
    else sprite(0, Math.floor((elapsed - 1440) / 105) % 7);
    ctx.lineCap = 'round';
    ctx.shadowColor = accent;
    ctx.shadowBlur = 6;
    for (const delay of [520, 700, 880]) {
      const progress = (elapsed - delay) / 760;
      if (progress < 0 || progress >= 1) continue;
      ctx.globalAlpha = 1 - progress;
      ctx.lineWidth = 4 - 2 * progress;
      ctx.beginPath();
      ctx.arc(122, 70, 7 + 45 * progress, -1.28, 0.24);
      ctx.stroke();
      for (let i = 0; i < 3; i++) {
        sparkle(ctx, 72 + i * 18, 46 - progress * (23 + 6 * i), 4 * Math.sin(Math.PI * progress));
      }
    }
  } else if (skin === 'player-fox') {
    if (step < 3) sprite(3, step + 2);
    else sprite(8, Math.min(11, step - 3));
    if (elapsed > 1000) {
      const pulse = Math.sin(Math.PI * (elapsed - 1000) / (duration - 1000));
      const light = ctx.createRadialGradient(115, 110, 1, 115, 110, 10 + 21 * pulse);
      light.addColorStop(0, '#fff8bc');
      light.addColorStop(0.35, '#ffb72baf');
      light.addColorStop(1, '#ff8c0000');
      ctx.fillStyle = light;
      ctx.fillRect(80, 75, 70, 70);
      ctx.fillStyle = accent;
      for (let i = 0; i < 5; i++) sparkle(ctx, 123 + i * 6, 101 - pulse * (17 + i * 7), pulse * 4);
    }
  } else if (skin === 'player-cat') {
    const jump = Math.min(1, elapsed / 1050);
    const rise = 4 * jump * (1 - jump) * 39;
    if (jump < 0.2) sprite(1, step, rise, 18 + 22 * jump);
    else if (jump < 0.8) sprite(6, Math.floor((jump - 0.2) / 0.6 * 7), rise + 9, 18 + 22 * jump);
    else if (jump < 1) sprite(2, step % 7, rise, 18 + 22 * jump);
    else sprite(0, (step - 14) % 7);
    for (let i = 0; i < 6; i++) {
      const t = jump - i * 0.08;
      if (t > 0 && t < 0.55) sparkle(ctx, 23 + t * 55, 95 - t * 80 + i * 4, 5 - t * 8);
    }
  } else if (skin === 'player-silver') {
    const jump = Math.min(1, elapsed / 1100);
    const rise = 36 * 4 * jump * (1 - jump);
    if (jump < 1) sprite(jump < 0.5 ? 1 : 2, Math.floor(jump * 14) % 7, rise);
    else sprite(0, step % 7);
    for (let i = 0; i < 16; i++) {
      const fall = (i * 0.37 + time * 1.5) % 1;
      const x = 10 + (i * 47 % 150) + 7 * Math.sin(fall * 6);
      sparkle(ctx, x, fall * 130, (2 + i % 4) * Math.sin(Math.PI * fall));
    }
  } else {
    const bark = elapsed % 780;
    if (elapsed < 1560) {
      sprite(7, Math.min(6, Math.floor(bark / 112)));
      ctx.lineWidth = 3;
      ctx.lineCap = 'round';
      for (const delay of [120, 250, 380]) {
        const t = (bark - delay) / 400;
        if (t < 0 || t > 1) continue;
        ctx.globalAlpha = 1 - t;
        ctx.beginPath();
        ctx.arc(131, 93, 8 + 35 * t, -0.92, 0.28);
        ctx.stroke();
      }
      ctx.globalAlpha = 1;
    } else sprite(0, step % 7);
  }
  ctx.restore();
}

export function celebrate(canvas, skin) {
  canvas.width = 180;
  canvas.height = 144;
  canvas.hidden = false;
  canvas.dataset.skin = skin;
  const ctx = canvas.getContext('2d');
  const start = performance.now();
  let frame;
  function draw(now) {
    const elapsed = Math.max(0, Math.min(duration, now - start));
    paint(ctx, skin, elapsed);
    if (elapsed < duration) frame = requestAnimationFrame(draw);
  }
  draw(matchMedia('(prefers-reduced-motion: reduce)').matches ? start + duration : start);
  return () => {
    cancelAnimationFrame(frame);
    canvas.hidden = true;
  };
}
