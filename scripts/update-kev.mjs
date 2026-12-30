// Copies CISA's Known Exploited Vulnerabilities list into data/kev.json as { id: "Vendor Product" }.
import { writeFileSync } from 'node:fs';

const res = await fetch('https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json');
const { dateReleased, vulnerabilities } = await res.json();
if (!(vulnerabilities?.length > 1000)) throw new Error('The CISA list looks incomplete, so nothing was saved.');
const cves = Object.fromEntries(vulnerabilities.filter(v => /^CVE-\d{4}-\d+$/.test(v.cveID)).map(v => [v.cveID, `${v.vendorProject} ${v.product}`.slice(0, 80)]));
writeFileSync(new URL('../data/kev.json', import.meta.url), JSON.stringify({ updated: dateReleased.slice(0, 10), cves }) + '\n');
console.log(Object.keys(cves).length, 'known exploited');
