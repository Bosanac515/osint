// Writes a Word file from report blocks: a .docx is a zip of XML files, stored here without compression.
const text = s => String(s).replace(/[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/gu, '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const run = (s, props = '') => `<w:r>${props && `<w:rPr>${props}</w:rPr>`}<w:t xml:space="preserve">${text(s)}</w:t></w:r>`;
const para = (s, style, props = '') => `<w:p><w:pPr>${style ? `<w:pStyle w:val="${style}"/>` : ''}</w:pPr>${run(s, props)}</w:p>`;
const WIDTH = 9360; // letter page with one-inch margins, in twentieths of a point

function table(head, rows, weights) {
  const total = weights.reduce((a, b) => a + b), widths = weights.map(w => Math.round((w / total) * WIDTH));
  const row = (cells, header) => `<w:tr><w:trPr><w:cantSplit/>${header ? '<w:tblHeader/>' : ''}</w:trPr>${cells.map((c, i) =>
    `<w:tc><w:tcPr><w:tcW w:w="${widths[i]}" w:type="dxa"/>${header ? '<w:shd w:val="clear" w:color="auto" w:fill="0A2230"/>' : ''}</w:tcPr>${para(c, 'Cell', header ? '<w:b/><w:color w:val="FFFFFF"/>' : !head && i === 0 ? '<w:b/>' : '')}</w:tc>`).join('')}</w:tr>`;
  const edge = side => `<w:${side} w:val="single" w:sz="4" w:space="0" w:color="B8C6CB"/>`;
  return `<w:tbl><w:tblPr><w:tblW w:w="${WIDTH}" w:type="dxa"/><w:tblBorders>${['top', 'left', 'bottom', 'right', 'insideH', 'insideV'].map(edge).join('')}</w:tblBorders><w:tblLayout w:type="fixed"/><w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tblCellMar></w:tblPr><w:tblGrid>${widths.map(w => `<w:gridCol w:w="${w}"/>`).join('')}</w:tblGrid>${head ? row(head, true) : ''}${rows.map(r => row(r)).join('')}</w:tbl><w:p/>`;
}
const STYLE = { h1: 'Title', h2: 'Heading1', h3: 'Heading2' };
const body = blocks => blocks.map(([kind, a, rows, weights]) => (kind === 'table' ? table(a, rows, weights) : kind === 'ul' ? a.map(t => para(t, 'ListBullet')).join('') : para(a, STYLE[kind]))).join('');

const W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"', R = 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"';
const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';
const REL = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/', TYPE = 'application/vnd.openxmlformats-officedocument.wordprocessingml.';
const style = (id, name, ppr, rpr) => `<w:style w:type="paragraph" w:styleId="${id}"><w:name w:val="${name}"/><w:basedOn w:val="Normal"/><w:qFormat/><w:pPr>${ppr}</w:pPr><w:rPr>${rpr}</w:rPr></w:style>`;

const FIXED = {
  '[Content_Types].xml': `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>${[['document', 'document.main'], ['styles', 'styles'], ['numbering', 'numbering'], ['footer1', 'footer']].map(([f, t]) => `<Override PartName="/word/${f}.xml" ContentType="${TYPE}${t}+xml"/>`).join('')}</Types>`,
  '_rels/.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="${REL}officeDocument" Target="word/document.xml"/></Relationships>`,
  'word/_rels/document.xml.rels': `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${['styles', 'numbering', 'footer'].map((t, i) => `<Relationship Id="rId${i + 1}" Type="${REL}${t}" Target="${t === 'footer' ? 'footer1' : t}.xml"/>`).join('')}</Relationships>`,
  'word/styles.xml': `<w:styles ${W}><w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="264" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>${[
    style('Title', 'Title', '<w:spacing w:after="240" w:line="240" w:lineRule="auto"/>', '<w:b/><w:color w:val="0A2230"/><w:sz w:val="44"/>'),
    style('Heading1', 'heading 1', '<w:keepNext/><w:spacing w:before="360" w:after="120"/><w:outlineLvl w:val="0"/>', '<w:b/><w:color w:val="0A2230"/><w:sz w:val="30"/>'),
    style('Heading2', 'heading 2', '<w:keepNext/><w:spacing w:before="240" w:after="80"/><w:outlineLvl w:val="1"/>', '<w:b/><w:color w:val="17404F"/><w:sz w:val="24"/>'),
    style('ListBullet', 'List Bullet', '<w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr><w:spacing w:after="60"/>', ''),
    style('Cell', 'Table Cell', '<w:spacing w:after="0" w:line="240" w:lineRule="auto"/>', '<w:sz w:val="20"/>')].join('')}</w:styles>`,
  'word/numbering.xml': `<w:numbering ${W}><w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="•"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="400" w:hanging="260"/></w:pPr></w:lvl></w:abstractNum><w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num></w:numbering>`,
  'word/footer1.xml': `<w:ftr ${W}><w:p><w:pPr><w:jc w:val="right"/></w:pPr><w:r><w:t xml:space="preserve">Page </w:t></w:r><w:fldSimple w:instr=" PAGE "><w:r><w:t>1</w:t></w:r></w:fldSimple></w:p></w:ftr>`,
};

const CRC = Uint32Array.from({ length: 256 }, (_, n) => { for (let k = 0; k < 8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1; return n; });
const crc32 = bytes => { let c = ~0; for (const b of bytes) c = CRC[(c ^ b) & 255] ^ (c >>> 8); return ~c >>> 0; };
const fields = list => { const v = new DataView(new ArrayBuffer(list.reduce((n, [size]) => n + size, 0))); let at = 0; for (const [size, value] of list) { size === 2 ? v.setUint16(at, value, true) : v.setUint32(at, value, true); at += size; } return new Uint8Array(v.buffer); };

function zip(files) {
  const parts = [], index = [];
  let at = 0;
  for (const [name, content] of Object.entries(files)) {
    const title = new TextEncoder().encode(name), data = new TextEncoder().encode(XML + content);
    // version, flags, method (0 = stored), time, date (1980-01-01), checksum, sizes, name length, extra length
    const meta = [[2, 20], [2, 0], [2, 0], [2, 0], [2, 33], [4, crc32(data)], [4, data.length], [4, data.length], [2, title.length], [2, 0]];
    parts.push(fields([[4, 0x04034b50], ...meta]), title, data);
    index.push(fields([[4, 0x02014b50], [2, 20], ...meta, [2, 0], [2, 0], [2, 0], [4, 0], [4, at]]), title);
    at += 30 + title.length + data.length;
  }
  const size = index.reduce((n, p) => n + p.length, 0), n = Object.keys(files).length;
  return [...parts, ...index, fields([[4, 0x06054b50], [2, 0], [2, 0], [2, n], [2, n], [4, size], [4, at], [2, 0]])];
}

export const DOCX = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
/** Returns the file as a list of byte chunks, ready for `new Blob()`. */
export const toDocx = blocks => zip({ ...FIXED, 'word/document.xml': `<w:document ${W} ${R}><w:body>${body(blocks)}<w:sectPr><w:footerReference w:type="default" r:id="rId3"/><w:pgSz w:w="12240" w:h="15840"/><w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/></w:sectPr></w:body></w:document>` });
