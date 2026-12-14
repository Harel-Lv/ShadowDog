// Draw the Shadow Cat and Shadow Fox animations on the same source grid used by Player.draw.
import { chromium } from '@playwright/test';
import { writeFile } from 'node:fs/promises';

function animateRunner(fox) {
  const canvas = document.createElement('canvas');
  canvas.width = 1200;
  canvas.height = 913;
  const ctx = canvas.getContext('2d');
  const ink = '#080911';
  const rim = '#30313f';
  const accent = fox ? '#ffae23' : '#82ffda';
  const tau = 2 * Math.PI;
  const counts = [7, 7, 7, 9, 11, 5, 7, 7, 12, 4];

  function shape(path, fill = ink) {
    ctx.fillStyle = fill;
    ctx.fill(new Path2D(path));
  }
  function oval(x, y, rx, ry, color = ink, angle = 0) {
    ctx.beginPath();
    ctx.ellipse(x, y, rx, ry, angle, 0, tau);
    ctx.fillStyle = color;
    ctx.fill();
  }
  function stroke(path, color, width) {
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.strokeStyle = color;
    ctx.lineWidth = width;
    ctx.stroke(new Path2D(path));
  }
  function glow(x, y, r) {
    const gradient = ctx.createRadialGradient(x, y, 0, x, y, r);
    gradient.addColorStop(0, fox ? '#ff9300bb' : '#75ffd96e');
    gradient.addColorStop(1, fox ? '#ff930000' : '#75ffd900');
    oval(x, y, r, r, gradient);
  }
  function head(x, y, angle, blink, hurt) {
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(angle);
    if (fox) {
      shape('M-15 -6 Q-21 -15 -21 -29 Q-8 -22 -4 -14 L4 -14 L6 -30 Q17 -21 17 -6 Q19 3 27 4 Q24 11 8 13 L-7 20 L-5 14 L-19 18 L-14 12 L-25 9 L-18 7 L-26 1 L-16 2 Z');
      shape('M-18 -23 Q-10 -18 -9 -13 L-15 -9 Z M8 -24 L8 -14 L15 -10 Z M-15 -6 Q-4 -20 14 -9 Q-3 -17 -15 -6 M-22 4 L-10 6 L-15 8 L-8 9 L-19 12 L-15 9 Z', rim);
      oval(26, 4, 2, 1.8);
    } else {
      shape('M-17 -5 Q-22 -16 -19 -28 Q-9 -24 -4 -15 Q2 -17 8 -15 L14 -27 Q20 -18 18 -5 Q24 9 13 14 Q-1 21 -15 12 L-21 8 L-16 8 L-23 3 L-17 4 Z');
      shape('M-17 -21 Q-14 -20 -9 -14 L-16 -10 Z M14 -21 L11 -14 L16 -11 Z', rim);
      shape('M-16 -6 Q-9 -17 5 -14 Q-9 -13 -16 -6', '#393a49');
    }
    for (const [ex, ey, radius] of [[-3, 1, 3.8], [12, -1, 3.1]]) {
      if (hurt) {
        stroke(`M${ex - 2} ${ey - 2} l4 4 m-4 0 l4 -4`, accent, 1.6);
      } else if (blink) {
        stroke(`M${ex - 3} ${ey} q3 2 6 -1`, accent, 1.6);
      } else {
        glow(ex, ey, 7);
        oval(ex, ey, radius, 4.2, fox ? '#ffe47c' : accent, -0.2);
      }
    }
    if (!fox) shape('M5 8 L10 7 L7 12 Z', '#f4faff');
    if (!fox) stroke('M-9 6 Q-16 5 -22 8 M-9 9 Q-15 9 -20 13 M16 5 Q20 3 23 4 M16 8 L22 10', '#f5f9ff', 1.15);
    ctx.restore();
  }

  function tail(path, x, y, tilt) {
    stroke(path, rim, 8);
    stroke(path, ink, 6.5);
    glow(x, y, 9);
    oval(x, y, 4, 3, accent, tilt);
  }

  // Rotate the brush at the hip so the tip follows the stride without stretching.
  function brush(x, y, angle, scale) {
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(angle);
    ctx.scale(scale, scale * 1.35);
    shape('M3 3 C-13 8 -18 -8 -35 -5 C-32 -21 -9 -21 -5 -9 L-6 -14 Q1 -10 3 3');
    shape('M-31 -11 Q-19 -24 -7 -11 Q-18 -20 -31 -11', rim);
    glow(-28, -10, 10);
    shape('M-35 -5 Q-34 -16 -19 -17 L-24 -13 L-17 -13 Q-24 -10 -24 -5 L-27 -8 Z', accent);
    ctx.restore();
  }

  function leg(x, y, kneeX, kneeY, pawX, pawY, far) {
    const color = far ? '#242530' : ink;
    stroke(`M${x} ${y} Q${x} ${kneeY} ${kneeX} ${kneeY} L${pawX} ${pawY}`, color, 6);
    oval(pawX + 1.5, pawY, 4.8, 3.2, color);
  }

  function pose(row, frame, count) {
    const t = tau * frame / count;
    const wave = Math.sin(t);
    if (row === 6) {
      ctx.save();
      ctx.translate(50, 60);
      ctx.rotate(t);
      oval(0, 0, 26, 26);
      if (fox) {
        ctx.scale(0.65, 0.65);
        head(6, -5, 0.25, false, false);
        ctx.scale(1 / 0.65, 1 / 0.65);
        shape('M-22 -12 C-31 13 -4 20 24 0 Q21 27 -3 26 Q-32 22 -22 -12', rim);
        shape('M-22 -12 C-29 11 -3 18 24 0 Q19 26 -3 24 Q-29 20 -22 -12');
        shape('M24 0 Q23 17 4 24 L8 18 L-2 20 L5 15 L-4 13 Q13 12 24 0', accent);
      } else {
        stroke('M19 11 C4 38 -35 10 -19 -12 Q-16 -19 -8 -19', rim, 5);
        stroke('M19 11 C4 38 -35 10 -19 -12 Q-16 -19 -8 -19', ink, 3);
        oval(-8, -19, 4, 2.6, accent);
        ctx.scale(0.72, 0.72);
        head(7, 1, 0.4, false, false);
      }
      ctx.restore();
      return;
    }
    // The fox's unused eighth row stores a one-shot tail sweep.
    const victory = fox && row === 8;
    const sitting = row === 5 || row === 0 || victory;
    const jumping = row === 1;
    const falling = row === 2;
    const hit = row === 4;
    const run = row === 3;
    const phase = tau * frame / 7;

    const rise = run ? 3 * Math.cos(2 * phase) : 1.6 * wave;
    const recoil = hit ? Math.sin(Math.PI * frame / 10) : 0;
    if (sitting) {
      const tip = 39 + wave * 4;
      if (victory) {
        if (frame < 5) brush(32, 78, 0.92 - frame * 0.18, 1.35 - frame * 0.13);
      }
      else if (fox) brush(32, 78, 0.92 + wave * 0.07, 1.51);
      else tail(`M41 76 C4 89 34 31 11 ${tip}`, 11, tip, -0.3);
      oval(49, 60 + wave, 18, 26, ink, 0.37);
      oval(40, 73, 16, 14);
      oval(42, 85, 12, 4);
      leg(62, 58, 66, 74, 65, 85, true);
      leg(55, 58, 56, 73, 55, 85, false);
      shape('M29 70 Q38 52 50 70 Q39 58 29 70', rim);
      head(61, 34 + wave * 1.5, -0.08 + wave * 0.04, (row === 0 || victory) && frame === 4, false);
      if (victory && frame >= 5) {
        const sweep = Math.min(1, (frame - 5) / 5);
        ctx.save();
        ctx.translate(29 + sweep * 58, 74 - 8 * sweep);
        ctx.rotate(-0.15 * sweep);
        ctx.scale(0.35 + 0.65 * sweep, 0.91);
        shape('M-70 -8 Q-54 9 -34 -1 Q-20 -10 0 0 Q-30 25 -61 12 Q-72 6 -70 -8', rim);
        shape('M-70 -8 Q-54 11 -34 1 Q-20 -8 0 0 Q-30 24 -61 11 Q-72 6 -70 -8');
        shape('M0 0 Q-9 9 -25 13 L-20 7 L-31 7 L-24 2 L-32 0 Q-18 -8 0 0', accent);
        ctx.restore();
      }
      return;
    }
    const y = 58 - rise - recoil * 6;
    const pitch = jumping ? -0.3 : falling ? 0.32 : -0.1 - recoil * 0.28;
    const tipY = falling ? 17 + wave * 4 : jumping ? 56 + wave * 5 : y - 19 + wave * 7;
    if (fox) brush(38, y, (falling ? 0.75 : jumping ? -0.26 : 0.40) + wave * 0.14, falling ? 1.15 : jumping ? 0.95 : 1.07);
    else tail(`M36 ${y} C16 ${y + 5} 25 ${tipY - 14} 12 ${tipY}`, 12, tipY, -0.4);
    for (const far of [true, false]) {
      const sign = far ? -1 : 1;
      // Stagger the pairs of feet for the fox's bounding gait.
      const legPhase = phase + (far ? Math.PI : 0);
      const stride = !run ? 0 : fox ? -sign * Math.cos(phase + sign * 0.42) : Math.cos(phase);
      const cycle = fox ? phase + sign * 0.42 : legPhase;
      const lift = run ? 13 * Math.max(0, Math.sin(cycle)) : 0;
      const hindX = jumping ? 17 + sign * 5 : falling ? 26 + sign * 6 : 34 + sign * stride * 17;
      const foreX = jumping ? 82 + sign * 5 : falling ? 70 + sign * 6 : 62 - sign * stride * 17;
      const hindY = jumping ? 77 + wave * 3 : falling ? 65 + wave * 4 : 85 - lift - recoil * 8;
      const foreY = jumping ? 51 + wave * 5 : falling ? 84 + wave * 1.6 : 85 - (run ? 13 * Math.max(0, -Math.sin(cycle)) : 0) - recoil * 13;
      leg(35, y, 30 + sign * stride * 8, (y + hindY) / 2 + 3, hindX, hindY, far);
      leg(60, y, 63 - sign * stride * 6, (y + foreY) / 2, foreX, foreY, far);
      if (far) {
        oval(47, y, 25, 14, ink, pitch);
        oval(35, y + 1, 13, 14);
        oval(62, y - 6, 12, 15, ink, pitch);
      }
    }
    const headY = jumping ? 33 + wave : falling ? 49 + wave : y - 15;
    head(70 - recoil * 7, headY, pitch * 0.5 + recoil * 0.24, false, hit && frame < 8);
    if (hit) {
      const x = 41 + 16 * Math.cos(t);
      const sy = 20 + 8 * Math.sin(t);
      shape(`M${x} ${sy - 5} l1.5 3.5 4 1.5 -4 1.5 -1.5 3.5 -1.5 -3.5 -4 -1.5 4 -1.5 Z`, '#fff6ac');
    }
  }

  for (const [row, count] of counts.entries()) {
    for (let frame = 0; frame < count; frame++) {
      ctx.save();
      ctx.translate(frame * 100, row * 91.3);
      pose(row, frame, count);
      ctx.restore();
    }
  }
  return canvas.toDataURL().split(',')[1];
}

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
try {
  const page = await browser.newPage();
  for (const skin of ['cat', 'fox']) {
    const data = await page.evaluate(animateRunner, skin === 'fox');
    await writeFile(new URL(`../client/assets/tool_image/player-${skin}.png`, import.meta.url), Buffer.from(data, 'base64'));
  }
} finally {
  await browser.close();
}
