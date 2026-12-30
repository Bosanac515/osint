// Rebuilds data/tools.json from the OSINT Framework's arf.json (MIT, Justin Nordine).
// Usage: node scripts/build-tools.mjs path/to/arf.json
import { readFileSync, writeFileSync } from 'node:fs';

// Left out on purpose: lookups aimed at a private person's home, love life or worst day.
const SKIP_CATEGORY = new Set(['Dating', 'People Search Engines', 'Telephone Numbers']);
const SKIP_GROUP = new Set(['Property Records', 'Birth Records', 'Death Records', 'US Voter Records', 'Android/Apps']);
const SKIP_NAME = /thatsthem|email to address|breach\.vip|mailscrap|voter|salary|sex offender|mugshot|inmate|most wanted|criminal search|crimereports|epstein|osint industries|fb email|fb identify|recover fb|nsfw|melissadata/i;

// Checked by hand, Dec 2026: closed down, or now redirects somewhere unrelated.
const GONE = new Set(['https://databases.today/', 'https://www.binaryedge.io/', 'https://fediverse.observer/']);

const usable = n => n.type === 'url' && /^https:\/\//.test(n.url) && !/[<>{}]|%3C|%7B/i.test(n.url) && !/\.onion(\/|$)/.test(n.url)
  && ['live', 'degraded'].includes(n.status) && !n.deprecated && n.description;

const tools = new Map();
(function walk(node, path) {
  const [, category, ...groups] = path;
  const group = groups.join('/');
  if (usable(node) && !GONE.has(node.url) && !SKIP_CATEGORY.has(category) && ![...SKIP_GROUP].some(g => group.startsWith(g)) && !SKIP_NAME.test(node.name)) {
    if (!tools.has(node.url)) tools.set(node.url, {
      name: node.name.replace(/\s*\((T|D|R|M|R\$|\$)\)\s*$/, ''),
      url: node.url,
      category,
      about: node.description,
      input: node.input || '',
      touches: node.opsec !== 'passive', // unrated counts as touching
      cost: node.pricing === 'paid' ? 'paid' : /freemium/.test(node.pricing) ? 'freemium' : 'free',
      login: !!node.registration,
      install: !!node.localInstall,
    });
  }
  for (const child of node.children ?? []) walk(child, [...path, node.name]);
})(JSON.parse(readFileSync(process.argv[2], 'utf8')), []);

const list = [...tools.values()].sort((a, b) => a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
writeFileSync(new URL('../data/tools.json', import.meta.url), '[\n' + list.map(t => JSON.stringify(t)).join(',\n') + '\n]\n');
console.log(list.length, 'tools');
