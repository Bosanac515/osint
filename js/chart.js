// The sea chart behind the search box. Every search term draws its own coastline.
const CELL = 14, LEVELS = 11;
const canvas = document.getElementById('chart');
const ctx = canvas.getContext('2d');
const still = matchMedia('(prefers-reduced-motion: reduce)');
let from, to, startedAt = 0, frame = 0;

function noise(seed) {
  let h = 2166136261;
  for (const c of seed) h = Math.imul(h ^ c.codePointAt(0), 16777619);
  const at = (x, y) => { let n = Math.imul(x, 374761393) + Math.imul(y, 668265263) + h; n = Math.imul(n ^ (n >>> 13), 1274126177); return ((n ^ (n >>> 16)) >>> 0) / 4294967295; };
  const ease = t => t * t * (3 - 2 * t);
  const layer = (x, y) => {
    const i = Math.floor(x), j = Math.floor(y), u = ease(x - i), v = ease(y - j);
    return (at(i, j) * (1 - u) + at(i + 1, j) * u) * (1 - v) + (at(i, j + 1) * (1 - u) + at(i + 1, j + 1) * u) * v;
  };
  return (x, y) => layer(x / 17, y / 13) * 0.72 + layer(x / 7 + 40, y / 6 + 40) * 0.28;
}

function draw(now) {
  const { width: w, height: h } = canvas.getBoundingClientRect();
  if (!w || !h) return;
  const ratio = Math.min(devicePixelRatio || 1, 2);
  if (canvas.width !== Math.round(w * ratio) || canvas.height !== Math.round(h * ratio)) { canvas.width = Math.round(w * ratio); canvas.height = Math.round(h * ratio); }
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const cols = Math.ceil(w / CELL) + 1, rows = Math.ceil(h / CELL) + 1;
  const linear = still.matches ? 1 : Math.min(1, (now - startedAt) / 1100), t = 1 - (1 - linear) ** 3;
  const depth = new Float32Array(cols * rows);
  for (let y = 0; y < rows; y++) for (let x = 0; x < cols; x++) depth[y * cols + x] = (t < 1 ? from(x, y) * (1 - t) : 0) + to(x, y) * t;

  for (let level = 0; level < LEVELS; level++) {
    const cut = 0.2 + level * 0.06;
    const land = new Path2D(), coast = new Path2D();
    for (let y = 0; y < rows - 1; y++) for (let x = 0; x < cols - 1; x++) {
      const corners = [[x, y], [x + 1, y], [x + 1, y + 1], [x, y + 1]];
      const d = corners.map(([a, b]) => depth[b * cols + a]);
      if (d.every(v => v < cut)) continue;
      const shape = [], crossings = [];
      for (let i = 0; i < 4; i++) {
        const j = (i + 1) % 4, [ax, ay] = corners[i], [bx, by] = corners[j];
        if (d[i] >= cut) shape.push([ax, ay]);
        if ((d[i] >= cut) !== (d[j] >= cut)) { const k = (cut - d[i]) / (d[j] - d[i]), p = [ax + (bx - ax) * k, ay + (by - ay) * k]; shape.push(p); crossings.push(p); }
      }
      if (level % 5 === 4) { shape.forEach(([a, b], i) => land[i ? 'lineTo' : 'moveTo'](a * CELL, b * CELL)); land.closePath(); }
      for (let i = 0; i + 1 < crossings.length; i += 2) { coast.moveTo(crossings[i][0] * CELL, crossings[i][1] * CELL); coast.lineTo(crossings[i + 1][0] * CELL, crossings[i + 1][1] * CELL); }
    }
    if (level % 5 === 4) { ctx.fillStyle = 'rgba(52, 116, 138, .2)'; ctx.fill(land); }
    ctx.strokeStyle = level % 5 === 4 ? 'rgba(122, 184, 200, .5)' : 'rgba(90, 150, 170, .26)';
    ctx.lineWidth = level % 5 === 4 ? 1.4 : 1;
    ctx.stroke(coast);
  }
  if (linear < 1) frame = requestAnimationFrame(draw);
}

export function chart(term) {
  from = to; to = noise(term); from ??= to;
  startedAt = performance.now();
  cancelAnimationFrame(frame);
  frame = requestAnimationFrame(draw);
}
new ResizeObserver(() => { cancelAnimationFrame(frame); if (to) frame = requestAnimationFrame(draw); }).observe(canvas);
