export const skins = [
  { id: 'player', name: 'Shadow Dog' },
  { id: 'player-silver', name: 'Silver Dog' },
  { id: 'player-cat', name: 'Shadow Cat' },
  { id: 'player-fox', name: 'Shadow Fox' },
  { id: 'player-tiger', name: 'Shadow Tiger' },
];

export function validSkin(id) {
  return skins.some((skin) => skin.id === id);
}

export function skinPicker(onSelect) {
  const group = document.getElementById('skins');
  const options = skins.map(({ id, name }) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.skin = id;
    const canvas = document.createElement('canvas');
    canvas.width = 100;
    canvas.height = 92;
    canvas.setAttribute('aria-hidden', 'true');
    button.append(canvas, name);
    group.append(button);
    button.addEventListener('click', () => {
      onSelect(id);
      button.blur();
    });
    return { id, button, image: document.getElementById(id), ctx: canvas.getContext('2d') };
  });
  let selected, occupied;
  let lastTime = -Infinity;
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  function preview(time) {
    requestAnimationFrame(preview);
    if (time - lastTime < 80 || !group.getClientRects().length) return;
    lastTime = time;
    for (const { id, button, image, ctx } of options) {
      if (!image.naturalWidth) continue;
      const animate = !reducedMotion.matches && (id === selected || button.matches(':hover, :focus-visible'));
      const frame = animate ? Math.floor(time / 85) % 7 : 0;
      ctx.clearRect(0, 0, 100, 92);
      ctx.drawImage(image, frame * 100, (animate ? 3 : 5) * 91.3, 100, 91.3, 0, 0, 100, 91.3);
    }
  }
  requestAnimationFrame(preview);
  return (choice, locked = false, taken) => {
    if (selected === choice && group.disabled === locked && taken === occupied) return;
    selected = choice;
    occupied = taken;
    group.disabled = locked;
    for (const { button, id } of options) {
      button.disabled = id === taken;
      button.title = button.disabled ? 'Opponent’s runner' : '';
      button.style.opacity = button.disabled ? '0.42' : '';
      button.setAttribute('aria-pressed', String(choice === id));
    }
  };
}
