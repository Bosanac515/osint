// Small page helpers shared by app.js and writeup.js.
import { safeUrl } from './lib.js?v=b8e611afa9';

export const $ = id => document.getElementById(id);
/** Builds an element. Text always goes in as text, never as HTML; the page's policy blocks innerHTML outright. */
export function h(tag, props = {}, ...children) {
  const el = Object.assign(document.createElement(tag), props);
  el.append(...children.flat().filter(Boolean));
  return el;
}
export const button = (text, onclick, className = 'link', label) => { const b = h('button', { type: 'button', className, onclick }, text); if (label) b.ariaLabel = label; return b; };
export const link = (text, url, className = '') => (safeUrl(url) ? h('a', { href: url, target: '_blank', rel: 'noopener noreferrer', className }, text) : h('span', {}, text));
export const plural = (n, word) => `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`;

/** A key kept for this tab only: gone when the tab closes, never written to disk by this site. */
export const tabKey = slot => ({
  get: () => { try { return sessionStorage.getItem(slot); } catch { return null; } },
  set: k => sessionStorage.setItem(slot, k),
  clear: () => { try { sessionStorage.removeItem(slot); } catch { /* storage blocked: nothing was saved */ } },
});

export async function copy(text, btn) {
  const before = btn.textContent;
  try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied'; } catch { btn.textContent = 'Copy blocked by browser'; }
  setTimeout(() => { btn.textContent = before; }, 1600);
}
export function download(name, parts, type) {
  const url = URL.createObjectURL(new Blob(parts, { type }));
  h('a', { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export const fileName = text => text.replace(/[^\w -]+/g, ' ').trim().replace(/\s+/g, '-').toLowerCase().slice(0, 60);
