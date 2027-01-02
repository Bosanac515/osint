// A picture of how what was found connects. Layout is pure; only drawMap touches the page.
const LIMITS = [1, 24, 20, 12];
const NAMES = new Set(['Subdomains', 'Mail', 'Hostnames', 'Work contacts', 'Related companies', 'Accounts with this name']);
const ADDRESS = /^[0-9a-f.:]+$/i;

/** Which findings become boxes, and which boxes are joined. Four columns: target, names, addresses, networks. */
export function mapData(subject, findings) {
  const use = findings.filter(f => !f.aside && f.scope !== 'out');
  const target = { col: 0, label: subject.value, flag: false };
  const cols = [new Map([[subject.value.toLowerCase(), target]]), new Map(), new Map(), new Map()];
  const put = (col, label, extra) => {
    const key = label.toLowerCase();
    const node = cols[col].get(key) ?? { col, label, flag: false };
    cols[col].set(key, node);
    node.flag ||= !!extra?.issues?.length;
    return node;
  };
  const named = use.filter(f => (NAMES.has(f.group) || (f.group === 'Company' && f.kind === 'domain'))
    && !(f.group === 'Mail' && f.note !== 'Mail server') && !(f.group === 'Subdomains' && f.value === subject.value));
  // What stands out first, then names that resolve, so the cut removes the least useful.
  named.sort((a, b) => !!b.issues?.length - !!a.issues?.length || !!b.ips?.length - !!a.ips?.length || a.value.localeCompare(b.value));
  const links = [];
  for (const f of named) links.push([target, put(1, f.value, f), f.group === 'Accounts with this name']);

  const own = use.find(f => f.group === 'Subdomains' && f.value === subject.value);
  target.flag = !!own?.issues?.length;
  const addresses = (from, ips) => { for (const ip of ips ?? []) links.push([from, put(2, ip)]); };
  for (const f of use) if (f.group === 'Addresses' && ADDRESS.test(f.value)) addresses(target, [f.value]);
  addresses(target, own?.ips);
  for (const f of named) addresses(cols[1].get(f.value.toLowerCase()), f.ips);

  for (const f of use) {
    if (f.group !== 'Network' || f.note === 'Abuse contact') continue;
    const ips = (f.nets ?? []).filter(ip => cols[2].has(ip));
    if (ips.length) for (const ip of ips) links.push([cols[2].get(ip), put(3, f.value)]);
    else if (!f.nets) links.push([target, put(3, f.value)]);
  }

  const nodes = [], kept = new Set();
  cols.forEach((col, i) => {
    const all = [...col.values()], shown = all.slice(0, LIMITS[i]);
    for (const n of shown) { nodes.push(n); kept.add(n); }
    // shortcut: a fixed cut per column instead of zooming or folding, revisit if people need the whole set
    if (all.length > shown.length) nodes.push({ col: i, label: `${all.length - shown.length} more not shown`, more: true });
  });
  const seen = new Set();
  const edges = links.filter(([a, b]) => kept.has(a) && kept.has(b)).filter(([a, b]) => { const k = `${nodes.indexOf(a)} ${nodes.indexOf(b)}`; return !seen.has(k) && seen.add(k); })
    .map(([a, b, weak]) => [nodes.indexOf(a), nodes.indexOf(b), !!weak]);
  return { nodes, edges };
}

const NS = 'http://www.w3.org/2000/svg';
const BOX = 200, GAP = 50, ROW = 34, HIGH = 26, PAD = 16;
const HEADS = ['Target', 'Names', 'Addresses', 'Networks'];

/** Colours are written onto each shape, so a saved copy looks the same without the site's stylesheet. */
export function drawMap({ nodes, edges }, title) {
  const make = (tag, attrs, text) => {
    const el = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
    if (text) el.textContent = text;
    return el;
  };
  const used = [...new Set(nodes.map(n => n.col))].sort();
  const count = c => nodes.filter(n => n.col === c).length;
  const rows = Math.max(...used.map(count));
  const width = PAD * 2 + used.length * BOX + (used.length - 1) * GAP, height = PAD * 2 + 24 + rows * ROW;
  const svg = make('svg', { xmlns: NS, viewBox: `0 0 ${width} ${height}`, width, height, role: 'img', 'aria-label': `Map of ${title}: ${nodes.length} items and ${edges.length} links`, 'font-family': 'ui-monospace, monospace', 'font-size': 12 });
  svg.append(make('rect', { width, height, fill: '#0a2230' }));
  const x = c => PAD + used.indexOf(c) * (BOX + GAP);
  const at = [0, 0, 0, 0];
  const place = nodes.map(n => ({ x: x(n.col), y: PAD + 24 + ((rows - count(n.col)) / 2 + at[n.col]++) * ROW }));
  for (const c of used) svg.append(make('text', { x: x(c), y: PAD + 10, fill: '#adc6cd' }, HEADS[c]));
  for (const [a, b, weak] of edges) {
    const p = place[a], q = place[b], x1 = p.x + BOX, y1 = p.y + HIGH / 2, y2 = q.y + HIGH / 2, mid = (x1 + q.x) / 2;
    svg.append(make('path', { d: `M${x1} ${y1} C${mid} ${y1} ${mid} ${y2} ${q.x} ${y2}`, fill: 'none', stroke: '#6b9cab', 'stroke-opacity': 0.6, ...(weak && { 'stroke-dasharray': '4 4' }) }));
  }
  nodes.forEach((n, i) => {
    const { x: nx, y: ny } = place[i], g = make('g', {});
    g.append(make('title', {}, n.flag ? `${n.label} (stands out)` : n.label),
      make('rect', { x: nx, y: ny, width: BOX, height: HIGH, rx: 5, fill: n.col === 0 ? '#17404f' : '#0f2d3d', stroke: n.flag ? '#ff8ac6' : '#2f6074', 'stroke-width': n.flag ? 2 : 1 }),
      make('text', { x: nx + 8, y: ny + 17, fill: n.more ? '#adc6cd' : '#f3e9cf' }, n.label.length > 26 ? `${n.label.slice(0, 25)}…` : n.label));
    svg.append(g);
  });
  return svg;
}
