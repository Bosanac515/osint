// Browsers may keep scripts for hours but the page for minutes. One shared version on every script and style
// address means a visitor never runs a new page with old code. Run `npm run stamp` after changing js/ or style.css.
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';

const root = new URL('../', import.meta.url), read = f => readFileSync(new URL(f, root), 'utf8');
const scripts = readdirSync(new URL('js/', root)).sort().map(f => 'js/' + f);
const VERSION = /\?v=[0-9a-f]{10}/g;
const version = '?v=' + createHash('sha256').update([...scripts, 'style.css'].map(f => read(f).replace(VERSION, '')).join('\0')).digest('hex').slice(0, 10);

export const stamped = file => {
  const bare = read(file).replace(VERSION, '');
  return file === 'index.html' ? bare.replace(/(src="js\/app\.js|href="style\.css)"/g, `$1${version}"`) : bare.replace(/(from '\.\/[\w-]+\.js)'/g, `$1${version}'`);
};
export const files = ['index.html', ...scripts];
if (process.argv[1]?.endsWith('stamp.mjs')) for (const f of files) writeFileSync(new URL(f, root), stamped(f));
