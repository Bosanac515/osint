// Small practice puzzles. The answers sit in plain sight here: it's a game, not a secret.

/** Made up for the puzzles: .example names and addresses reserved for documentation. */
export const SAMPLE_HEADERS = `Return-Path: <bounce@mailer.billing-desk.example>
Received: from mx.yourcompany.example (mx.yourcompany.example [198.51.100.7])
 by inbox.yourcompany.example; Tue, 5 Jan 2027 09:14:09 -0600
Received: from mailer.billing-desk.example (unknown [203.0.113.66])
 by mx.yourcompany.example; Tue, 5 Jan 2027 09:14:07 -0600
Authentication-Results: mx.yourcompany.example;
 spf=pass smtp.mailfrom=mailer.billing-desk.example;
 dkim=none; dmarc=fail header.from=yourcompany.example
From: "IT Help Desk" <helpdesk@yourcompany.example>
Reply-To: <support@yourcompany-login.example>
To: <you@yourcompany.example>
Subject: Your password expires today
Date: Tue, 5 Jan 2027 09:14:05 -0600
Message-ID: <77412@mailer.billing-desk.example>`;

export const PUZZLES = [
  { id: 'reply', title: 'Where does your reply go?', ask: 'Read the sample email headers. If you press Reply, which domain gets your answer?', answers: ['yourcompany-login.example'], hint: 'Look at Reply-To, not From.', headers: true },
  { id: 'origin', title: 'Where did it start?', ask: 'Same headers. What IP address handed the message to the company’s mail server?', answers: ['203.0.113.66'], hint: 'Received lines are stacked newest first. Read the lower one.', headers: true },
  { id: 'camera', title: 'Which camera?', ask: 'Download the puzzle photo and read its details. What is the camera model?', answers: ['lookout 9', 'bosa lookout 9'], hint: 'Use “Read a photo” on the downloaded file.', photo: true },
  { id: 'city', title: 'Which city?', ask: 'Same photo. Which city do its coordinates point to?', answers: ['paris'], hint: 'Open the coordinates on a map.', photo: true },
  { id: 'operator', title: 'Search one site only', ask: 'Which search operator limits results to a single website? Type the operator.', answers: ['site:', 'site'], hint: 'It ends with a colon.' },
  { id: 'record', title: 'Who takes the mail?', ask: 'Which DNS record type lists the servers that receive a domain’s email?', answers: ['mx', 'mx record'], hint: 'Two letters.' },
  { id: 'network', title: 'Whose address?', ask: 'Look up 1.1.1.1. Which company runs that network?', answers: ['cloudflare', 'cloudflare inc', 'cloudflare net', 'cloudflarenet'], hint: 'Check the Network group.' },
  { id: 'reverse', title: 'Name that address', ask: 'Look up 8.8.8.8. What hostname does it point back to?', answers: ['dns.google'], hint: 'Check the Hostnames group.' },
];

const plain = s => String(s).toLowerCase().trim().replace(/^https?:\/\//, '').replace(/[\s,]+/g, ' ').replace(/[./]+$/, '');
export const right = (puzzle, answer) => puzzle.answers.some(a => plain(a) === plain(answer));
