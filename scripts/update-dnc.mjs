// Copies the last 30 days of the FTC's reported-call files into data/dnc/<area code>.json, so the browser
// can check a number against them without sending the number anywhere.
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';

const CSV = /("(?:[^"]|"")*"|[^,]*)(,|$)/g;
const cells = line => [...line.matchAll(CSV)].map(m => m[1].replace(/^"|"$/g, '').replaceAll('""', '"'));

/** Adds one day's file to `numbers`: phone -> [reports, robocalls, last date, subject]. */
export function addDay(csv, numbers) {
  const [head, ...lines] = csv.split(/\r?\n/);
  if (!head.startsWith('Company_Phone_Number,Created_Date')) throw new Error('The FTC file changed shape.');
  let rows = 0;
  for (const line of lines) {
    const c = cells(line), phone = c[0], date = c[1]?.slice(0, 10);
    if (!/^[2-9]\d\d[2-9]\d{6}$/.test(phone) || !/^\d{4}-\d\d-\d\d$/.test(date)) continue;
    const e = numbers.get(phone) ?? [0, 0, '', ''];
    e[0]++; rows++;
    if (c[7] === 'Y') e[1]++;
    if (date >= e[2]) { e[2] = date; e[3] = c[6] === 'No Subject Provided' || c[6] === 'Other' ? e[3] : c[6].slice(0, 80); }
    numbers.set(phone, e);
  }
  return rows;
}

async function main() {
  const numbers = new Map(), days = [], answers = {};
  let rows = 0;
  for (let ago = 30; ago >= 0; ago--) {
    const day = new Date(Date.now() - ago * 864e5).toISOString().slice(0, 10);
    const res = await fetch(`https://www.ftc.gov/sites/default/files/DNC_Complaint_Numbers_${day}.csv`, { signal: AbortSignal.timeout(60000), headers: { 'user-agent': 'BosaTek-OSINT (+https://osint.bosatek.com)', accept: 'text/csv' } });
    answers[res.status] = (answers[res.status] ?? 0) + 1;
    if (res.status === 404) continue; // weekends and holidays
    if (!res.ok) throw new Error(`FTC answered ${res.status} for ${day}`);
    rows += addDay(await res.text(), numbers);
    days.push(day);
  }
  if (days.length < 10 || rows < 30000) throw new Error(`Only ${days.length} days and ${rows} reports (FTC answers by status: ${JSON.stringify(answers)}), so nothing was saved.`);
  const areas = new Map();
  for (const phone of [...numbers.keys()].sort()) (areas.get(phone.slice(0, 3)) ?? areas.set(phone.slice(0, 3), []).get(phone.slice(0, 3))).push(`"${phone.slice(3)}":${JSON.stringify(numbers.get(phone))}`);
  const dir = new URL('../data/dnc/', import.meta.url);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir);
  // one number per line, so weekly commits stay small
  // shortcut: the files live in git, so history grows each week; publish them as a Pages build artifact if the repo gets heavy
  for (const [area, lines] of areas) writeFileSync(new URL(`${area}.json`, dir), `{\n${lines.join(',\n')}\n}\n`);
  writeFileSync(new URL('index.json', dir), JSON.stringify({ from: days[0], to: days.at(-1) }) + '\n');
  console.log(numbers.size, 'numbers from', rows, 'reports');
}

if (import.meta.url === `file://${process.argv[1]}`) await main();
