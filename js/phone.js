// Phone numbers: what can be known about the number itself. Nothing here looks for who owns it.
const TOLL_FREE = /^(800|833|844|855|866|877|888)/;
const ONE_RING = /^(268|284|473|649|664|767|809|829|849|876)/; // Caribbean codes used in call-back scams
const VOIP = /bandwidth|onvoy|inteliquent|twilio|telnyx|peerless|level 3|commio|sinch|vonage|magicjack|ymax|google|textnow|pinger|enflick|skype|voip|ip phone|nuso|fractel|terra nova|ton80|ip horizon|hd carrier|wide voice|plivo|signalwire|vitelity|flowroute|thinq|intelepeer|brightlink/i;

const CALLING = '7RU 20EG 27ZA 30GR 31NL 32BE 33FR 34ES 36HU 39IT 40RO 41CH 43AT 44GB 45DK 46SE 47NO 48PL 49DE 51PE 52MX 53CU 54AR 55BR 56CL 57CO 58VE 60MY 61AU 62ID 63PH 64NZ 65SG 66TH 81JP 82KR 84VN 86CN 90TR 91IN 92PK 93AF 94LK 95MM 98IR 212MA 213DZ 216TN 218LY 220GM 221SN 223ML 225CI 229BJ 232SL 233GH 234NG 237CM 243CD 244AO 249SD 250RW 251ET 252SO 254KE 255TZ 256UG 260ZM 263ZW 351PT 352LU 353IE 354IS 355AL 356MT 357CY 358FI 359BG 370LT 371LV 372EE 373MD 374AM 375BY 380UA 381RS 382ME 385HR 386SI 387BA 389MK 420CZ 421SK 501BZ 502GT 503SV 504HN 505NI 506CR 507PA 509HT 591BO 593EC 595PY 598UY 673BN 675PG 679FJ 852HK 853MO 855KH 856LA 880BD 886TW 961LB 962JO 963SY 964IQ 965KW 966SA 967YE 968OM 970PS 971AE 972IL 973BH 974QA 975BT 976MN 977NP 992TJ 993TM 994AZ 995GE 996KG 998UZ';
const COUNTRIES = Object.fromEntries(CALLING.split(' ').map(c => [c.slice(0, -2), c.slice(-2)]));

/** Reads a typed phone number. US and Canada numbers become 515-555-0123; others stay +countrynumber. */
export function phoneOf(text) {
  const s = text.trim();
  if (!/^\+?[\d\s().-]{7,25}$/.test(s)) return null;
  const d = s.replace(/\D/g, ''), plus = s.startsWith('+');
  const nanp = !plus && d.length === 10 ? d : d.length === 11 && d[0] === '1' ? d.slice(1) : null;
  if (nanp) return /^[2-9]\d\d[2-9]\d{6}$/.test(nanp) ? { value: `${nanp.slice(0, 3)}-${nanp.slice(3, 6)}-${nanp.slice(6)}`, nanp } : null;
  return plus && d[0] !== '1' && d.length >= 8 && d.length <= 15 ? { value: `+${d}`, nanp: null } : null;
}

const row = (value, note, issues = []) => ({ group: 'Phone number', value, note, issues });

/** What the digits alone say, with no lookup. */
export function phoneFacts({ value, nanp }) {
  if (!nanp) {
    const code = [3, 2, 1].map(n => value.slice(1, 1 + n)).find(c => COUNTRIES[c]);
    return [code ? row(new Intl.DisplayNames(['en'], { type: 'region' }).of(COUNTRIES[code]), `Country code +${code}. Deeper checks only cover US and Canada numbers`)
      : row('Country code not recognised', 'It may be typed wrong or faked')];
  }
  if (TOLL_FREE.test(nanp)) return [row('Toll-free number', 'Used by businesses, and often faked by scammers posing as one')];
  if (nanp.startsWith('900')) return [row('Premium-rate number', '900 numbers bill the caller', ['phone-premium'])];
  if (/^\d{3}55501\d\d$/.test(nanp)) return [row('Made-up number', '555-0100 to 555-0199 are reserved for films and examples')];
  if (ONE_RING.test(nanp)) return [row('Outside the US and Canada billing area', 'Looks domestic but can bill as international', ['phone-onering'])];
  return [];
}

/** Picks the block holding this number from localcallingguide's XML, and says what kind of company holds it. */
export function parsePrefix(xml, nanp) {
  const rows = String(xml).split('<prefixdata>').slice(1).map(b => Object.fromEntries([...b.matchAll(/<([\w-]+)>([^<]*)<\/\1>/g)].map(m => [m[1], m[2].replaceAll('&amp;', '&').replaceAll('&apos;', '’')])));
  const hit = rows.find(r => r.x === nanp[6]) ?? rows.find(r => r.x === 'A');
  if (!hit) return [row('No company holds this number block', 'The number may not be in service, which can mean it was faked', ['phone-unassigned'])];
  const company = hit['company-name'] ?? '', type = hit['company-type'];
  const kind = type === 'W' ? 'Mobile' : type === 'I' ? 'Landline' : VOIP.test(company) ? 'Internet phone (VoIP)' : 'Landline or internet phone';
  return [
    row(kind, 'Estimate from who holds the number block', kind.includes('VoIP') ? ['phone-voip'] : []),
    ...(company ? [row(company, 'Company the block was given to. The number may have moved to another since')] : []),
    ...(hit.rc ? [row(`${hit.rc}, ${hit.region}`, 'Where the number was set up, not where the caller is')] : []),
  ];
}

const report = (value, note, issues = []) => ({ group: 'Scam reports', value, note, issues });
const count = (n, word) => `${n.toLocaleString('en-US')} ${word}${n === 1 ? '' : 's'}`;

export function parseFcc(rows) {
  if (!rows.length) return [report('No FCC complaints', 'Most scam numbers are never reported, so this doesn’t make it safe')];
  const kinds = new Map();
  for (const r of rows) if (r.type_of_call_or_messge) kinds.set(r.type_of_call_or_messge, (kinds.get(r.type_of_call_or_messge) ?? 0) + 1);
  const dates = rows.map(r => String(r.ticket_created).slice(0, 10)).sort();
  const top = [...kinds].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, n]) => `${k} (${n})`).join(', ');
  return [report(`${rows.length >= 1000 ? 'Over ' : ''}${count(rows.length, 'FCC complaint')}`, [`${dates[0]} to ${dates.at(-1)}`, top].filter(Boolean).join('; '), ['phone-reported'])];
}

/** `entry` is [reports, robocalls, last date, subject] from this site's copy of the FTC files. */
export function parseDnc(entry, { from, to }) {
  if (!entry) return [report('Not in recent FTC reports', `Checked ${from} to ${to}`)];
  const [n, robo, last, subject] = entry;
  return [report(count(n, 'FTC report'), [`Latest ${last}`, robo && count(robo, 'robocall'), subject].filter(Boolean).join('; '), ['phone-reported'])];
}
