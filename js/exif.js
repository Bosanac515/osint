// Reads what a photo says about itself. The file stays in the browser. Every offset comes from a stranger, so reads are bounds-checked.
const IFD0 = { 0x010f: 'Camera maker', 0x0110: 'Camera model', 0x0131: 'Software', 0x0132: 'Last saved', 0x013b: 'Artist', 0x8298: 'Copyright', 0x010e: 'Description' };
const EXIF = { 0x9003: 'Taken', 0x9011: 'Time zone', 0xa430: 'Camera owner', 0xa431: 'Camera serial number', 0xa434: 'Lens' };
const SIZE = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };

const clean = s => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+/g, ' ').trim().slice(0, 300);
const ascii = (bytes, at, n) => String.fromCharCode(...bytes.subarray(at, at + n));
const isTiff = (b, at) => (b[at] === 0x49 && b[at + 1] === 0x49 && b[at + 2] === 42 && b[at + 3] === 0) || (b[at] === 0x4d && b[at + 1] === 0x4d && b[at + 2] === 0 && b[at + 3] === 42);

export function kindOf(b) {
  if (b[0] === 0xff && b[1] === 0xd8) return 'JPEG';
  if (ascii(b, 1, 3) === 'PNG') return 'PNG';
  if (ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 4) === 'WEBP') return 'WebP';
  if (ascii(b, 4, 4) === 'ftyp' && /hei|mif|msf|avif/.test(ascii(b, 8, 4))) return 'HEIC';
  return isTiff(b, 0) ? 'TIFF' : null;
}

/** Where the EXIF block starts, whatever the file wraps it in. */
function findTiff(b, kind) {
  if (kind === 'TIFF') return 0;
  if (kind === 'PNG' || kind === 'WebP') {
    const view = new DataView(b.buffer, b.byteOffset, b.byteLength), png = kind === 'PNG';
    for (let at = png ? 8 : 12; at + 8 <= b.length;) {
      const size = view.getUint32(png ? at : at + 4, !png), name = ascii(b, png ? at + 4 : at, 4);
      if (name === 'eXIf' || name === 'EXIF') return isTiff(b, at + 8) ? at + 8 : at + 14;
      at += png ? size + 12 : size + 8 + (size & 1);
    }
    return -1;
  }
  for (let at = b.indexOf(0x45); at >= 0 && at + 10 < b.length; at = b.indexOf(0x45, at + 1)) {
    if (ascii(b, at, 6) === 'Exif\0\0' && isTiff(b, at + 6)) return at + 6;
  }
  return -1;
}

function directory(view, start, at, little) {
  const out = new Map();
  const count = Math.min(view.getUint16(start + at, little), 300);
  for (let i = 0; i < count; i++) {
    const entry = start + at + 2 + i * 12;
    if (entry + 12 > view.byteLength) break;
    const tag = view.getUint16(entry, little), type = view.getUint16(entry + 2, little), n = view.getUint32(entry + 4, little), size = (SIZE[type] ?? 0) * n;
    if (!size || size > 4000) continue;
    const from = size <= 4 ? entry + 8 : start + view.getUint32(entry + 8, little);
    if (from + size > view.byteLength) continue;
    if (type === 2) out.set(tag, clean(new TextDecoder().decode(new Uint8Array(view.buffer, view.byteOffset + from, size))));
    else if (type === 5 || type === 10) out.set(tag, Array.from({ length: n }, (_, k) => {
      const read = type === 5 ? 'getUint32' : 'getInt32', bottom = view[read](from + k * 8 + 4, little);
      return bottom ? view[read](from + k * 8, little) / bottom : 0;
    }));
    else out.set(tag, type === 3 ? view.getUint16(from, little) : type === 4 || type === 9 ? view.getUint32(from, little) : view.getUint8(from));
  }
  return out;
}

/** Text notes that PNG files carry outside EXIF. */
function pngText(b) {
  const view = new DataView(b.buffer, b.byteOffset, b.byteLength), rows = [];
  for (let at = 8; at + 12 <= b.length && rows.length < 20;) {
    const size = view.getUint32(at), name = ascii(b, at + 4, 4);
    if (name === 'tEXt' || name === 'iTXt') {
      const parts = new TextDecoder().decode(b.subarray(at + 8, at + 8 + Math.min(size, 2000))).split('\0').filter(Boolean);
      if (parts.length > 1) rows.push([clean(parts[0]).slice(0, 40), clean(parts.at(-1))]);
    }
    at += size + 12;
  }
  return rows;
}

const degrees = (parts, ref, negative) => (Array.isArray(parts) && parts.length === 3 ? (parts[0] + parts[1] / 60 + parts[2] / 3600) * (ref === negative ? -1 : 1) : null);
const date = s => String(s).replace(/^(\d{4}):(\d\d):(\d\d)/, '$1-$2-$3');

export function readPhoto(bytes) {
  const kind = kindOf(bytes);
  if (!kind) return { error: 'That isn’t a photo this can read. Try a JPEG, HEIC, PNG, WebP or TIFF.' };
  const rows = [];
  let gps = null;
  try {
    const start = findTiff(bytes, kind);
    if (start >= 0 && isTiff(bytes, start)) {
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), little = bytes[start] === 0x49;
      const main = directory(view, start, view.getUint32(start + 4, little), little);
      const sub = main.has(0x8769) ? directory(view, start, main.get(0x8769), little) : new Map();
      for (const [tags, names] of [[main, IFD0], [sub, EXIF]]) for (const [tag, label] of Object.entries(names)) {
        const value = tags.get(Number(tag));
        if (typeof value === 'string' && value) rows.push([label, label === 'Taken' || label === 'Last saved' ? date(value) : value]);
      }
      if (main.has(0x8825)) {
        const g = directory(view, start, main.get(0x8825), little);
        const lat = degrees(g.get(2), g.get(1), 'S'), lon = degrees(g.get(4), g.get(3), 'W');
        if (lat != null && lon != null && Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && (lat || lon)) {
          gps = { lat: +lat.toFixed(6), lon: +lon.toFixed(6) };
          const height = g.get(6)?.[0];
          if (height != null) rows.push(['Height', `${Math.round(height)} m ${g.get(5) === 1 ? 'below' : 'above'} sea level`]);
        }
      }
    }
    if (kind === 'PNG') rows.push(...pngText(bytes));
  } catch { /* a damaged block: keep whatever was read before it */ }
  return { kind, rows, gps };
}
