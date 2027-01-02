// The phone layout: a bar within thumb's reach and a sheet of tiles. Each one presses the button the desktop layout already has.
import { $, button, h } from './dom.js?v=71d9d97a17';
import { icon } from './keys.js?v=71d9d97a17';

const BAR = [['Search', 'search'], ['Case file', 'folder', 'open-case', 'case-count'], ['AI review', 'groq', 'open-ai', 'ai-state'], ['More', 'grid']];
const TILES = [['Email headers', 'mail', 'open-headers'], ['Read a photo', 'camera', 'open-photo'], ['Challenges', 'flag', 'open-challenge'], ['API keys', 'key', 'open-keys', 'keys-count'],
  ['Scope', 'target', 'open-scope', 'scope-state'], ['Bulk check', 'list', 'open-bulk'], ['All tools', 'tools', 'directory'], ['How to use', 'help', 'open-help']];

export function setupMobile() {
  for (const [id, name] of [['open-headers', 'mail'], ['open-photo', 'camera'], ['open-challenge', 'flag']]) $(id).prepend(icon(name));
  const badges = [];
  const item = ([label, art, target, badge], press) => {
    const el = button('', press, '');
    const mark = badge && h('b', { className: 'count' });
    if (mark) badges.push([mark, $(badge)]);
    el.append(icon(art), h('span', {}, label), mark || '');
    return el;
  };
  const go = target => {
    sheet.close();
    if (target === 'directory') $(target).scrollIntoView({ behavior: 'smooth' });
    else $(target).click();
  };
  const sheet = h('dialog', { id: 'sheet', ariaLabel: 'Menu', onclick: e => { if (e.target === sheet) sheet.close(); } },
    h('div', { className: 'tiles' }, TILES.map(t => item(t, () => go(t[2])))), button('Close', () => sheet.close(), ''));
  const bar = h('nav', { id: 'tabbar', ariaLabel: 'Quick menu' }, BAR.map(t => item(t, () => {
    if (t[2]) $(t[2]).click();
    else if (t[0] === 'More') sheet.showModal();
    else { scrollTo({ top: 0, behavior: 'smooth' }); $('q').focus({ preventScroll: true }); $('q').select(); }
  })));
  document.body.append(bar, sheet);
  // The desktop menu keeps the counts up to date, so copy them from there.
  const sync = () => { for (const [mark, from] of badges) mark.textContent = from.textContent === 'off' ? '' : from.textContent; };
  new MutationObserver(sync).observe(document.querySelector('.bar nav'), { subtree: true, childList: true, characterData: true });
  sync();
}
