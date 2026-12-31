// People: public records that the person put there themselves, or that cover public figures.
// Each match stays separate. Nothing here joins them into one profile or looks for where anyone lives.

/** Puts matches that mention the company first, and says which they are. */
export function namesakes(list, company = '') {
  const want = company.toLowerCase();
  const hit = p => !!want && p.text.toLowerCase().includes(want);
  return [...list].sort((a, b) => hit(b) - hit(a)).slice(0, 8)
    .map(p => ({ group: 'People with this name', value: p.value, note: hit(p) ? `Mentions ${company}. ${p.note}` : p.note, href: p.href, key: p.href }));
}

export function parseOrcid(json, company) {
  return namesakes((json?.['expanded-result'] ?? []).filter(r => /^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$/.test(r['orcid-id'])).map(r => {
    const places = (r['institution-name'] ?? []).slice(0, 4).join(', ');
    return { value: [r['given-names'], r['family-names']].filter(Boolean).join(' '), text: places,
      note: places ? `ORCID researcher record: ${places}` : 'ORCID researcher record with no organisation listed', href: `https://orcid.org/${r['orcid-id']}` };
  }), company);
}
