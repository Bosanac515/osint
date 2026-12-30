// What changed since an earlier "Raw data" report. The file is read in the browser and never uploaded.
const text = (v, max = 500) => (typeof v === 'string' ? v.slice(0, max) : '');
const worked = s => /found$|^nothing$|checked$/.test(s.text);
const idOf = f => `${f.group}\n${f.value}`.toLowerCase();
// These change by themselves, so a difference means nothing.
const noise = f => ['Other matches for this name', 'Tags', 'Past page scans', 'Reputation'].includes(f.group) || /^\d+ lower-risk/.test(f.value);
const isLive = f => !!f.ips?.length && !f.dead;

export function readOldReport(raw) {
  const wrong = new Error('That isn’t a report from this site. Choose a file saved with “Raw data”.');
  let json;
  try { json = JSON.parse(raw); } catch { throw wrong; }
  if (!Array.isArray(json?.targets) || !json.targets.length || Number.isNaN(Date.parse(json.generated))) throw wrong;
  return { date: new Date(json.generated).toISOString().slice(0, 10), targets: json.targets.slice(0, 50).map(t => {
    if (!text(t?.target) || !Array.isArray(t.findings) || !Array.isArray(t.sources)) throw wrong;
    return { target: text(t.target), type: text(t.type), sources: t.sources.map(s => ({ name: text(s?.name), text: text(s?.text) })),
      findings: t.findings.slice(0, 50000).filter(f => f && text(f.group) && text(f.value)).map(f => ({ group: text(f.group), value: text(f.value), note: text(f.note), live: text(f.live), dead: f.dead === true, ips: Array.isArray(f.ips) ? f.ips.map(i => text(i)) : undefined, sources: Array.isArray(f.sources) ? f.sources.map(s => text(s)) : [] })) };
  }) };
}

// Facts that hold one value at a time, so old and new belong together: "DMARC: none" became "DMARC: reject".
const slot = f => (f.group === 'Registration' && f.note ? `${f.group} ${f.note}` : f.group === 'Mail' && /^(No )?(DMARC|SPF)\b/.test(f.value) ? `Mail ${f.value.match(/DMARC|SPF/)[0]}` : f.group === 'Mail' && f.value.includes(': ') ? `Mail ${f.value.split(':')[0]}` : null);

export function changes(old, run) {
  const before = new Map(old.findings.filter(f => !noise(f)).map(f => [idOf(f), f])), now = new Map(run.findings.filter(f => !noise(f)).map(f => [idOf(f), f]));
  const ranThen = new Set(old.sources.filter(worked).map(s => s.name)), ranNow = new Set(run.sources.filter(worked).map(s => s.name));
  let unsure = 0;
  // A source that was down, or a deep check run only once, would make everything it knows look new or gone.
  let added = [...now].filter(([id, f]) => !before.has(id) && (f.sources.some(s => ranThen.has(s)) || (unsure++, false))).map(([, f]) => f);
  let gone = [...before].filter(([id, f]) => !now.has(id) && (f.sources.every(s => ranNow.has(s)) || (unsure++, false))).map(([, f]) => f);
  const changed = [];
  for (const f of [...added]) {
    const pair = slot(f) && gone.find(g => slot(g) === slot(f));
    if (!pair) continue;
    const what = slot(f).replace(/^(Registration|Mail) /, ''), short = v => (v.startsWith(`${what}: `) ? v.slice(what.length + 2) : v);
    changed.push({ what, from: short(pair.value), to: short(f.value) });
    added = added.filter(x => x !== f); gone = gone.filter(x => x !== pair);
  }
  for (const [id, f] of now) {
    const was = before.get(id);
    if (was?.live && f.live && isLive(was) !== isLive(f)) changed.push({ what: f.value, from: isLive(was) ? 'live' : 'not live', to: isLive(f) ? 'live' : 'not live' });
  }
  return { added, gone, changed, unsure };
}
