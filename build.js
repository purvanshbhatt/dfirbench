// Builds the static site into dist/. Run: node build.js   (BASE=https://your.domain node build.js)
const fs = require('fs'), path = require('path');
const BASE = (process.env.BASE || 'https://dfirbench.vercel.app').replace(/\/$/, '');
const COFFEE = 'https://buymeacoffee.com/purvanshbhatt';
const REPO = 'https://github.com/purvanshbhatt/dfirbench';
const AUTHOR = { name: 'Purvansh Bhatt', url: 'https://purvanshbhatt.github.io/' };
const OUT = path.join(__dirname, 'dist');
const CSP = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data: blob:; connect-src 'none'; form-action 'none'; base-uri 'none'";
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

// ---------- Tools ----------
const TOOLS = [
  { slug: 'email-header-analyzer', src: 'header', nav: 'Email headers', name: 'Email header analyzer',
    title: 'Email Header Analyzer (SPF, DKIM, DMARC) | DFIR Bench',
    desc: 'Paste raw email headers or drop an .eml file to check SPF, DKIM and DMARC, spot spoofed senders and trace every hop. Runs in your browser; nothing is uploaded.',
    ask: 'Did this email really come from who it says?', input: 'Raw headers or an .eml file',
    how: ['Open the suspicious email and copy its raw headers. In Gmail use ⋮ → Show original; in Outlook use File → Properties → Internet headers.',
      'Paste them into the box, or drop the .eml file on it.',
      'Read the SPF, DKIM and DMARC results, then the findings: mismatched Return-Path, Reply-To or DKIM signer domains are the classic spoofing signs.',
      'Check the delivery path. The first hop is the sending server; a negative delay means a clock is wrong or a Received header was forged.'],
    checks: ['SPF, DKIM and DMARC results from Authentication-Results and Received-SPF', 'From vs Return-Path, Reply-To and DKIM signing domain alignment', 'Every Received hop in order, with source IPs and the delay between hops', 'Hop timestamps that go backwards'],
    faq: [['Is it safe to paste headers from a real phishing email?', 'Yes. The analysis runs in your browser and the page is not allowed to open any network connection, so the headers never leave your machine.'],
      ['Why does DMARC fail when SPF and DKIM pass?', 'DMARC also needs alignment: the domain that passed SPF or DKIM must match the From domain. A pass for a different domain, such as a bulk mail provider, does not count.'],
      ['Does it check the DKIM signature itself?', 'No. It reads the results the receiving server recorded. Re-verifying DKIM needs a DNS lookup, which this tool does not make by design.']] },
  { slug: 'ioc-extractor', src: 'ioc', nav: 'IOCs', name: 'IOC extractor',
    title: 'IOC Extractor and Defang Tool | DFIR Bench',
    desc: 'Pull IPs, domains, URLs, emails, hashes and CVEs out of any text. Reads defanged input; exports defanged lists, CSV, Splunk and KQL searches. No upload.',
    ask: 'Which IPs, domains and hashes are in this report?', input: 'Any text: alerts, reports, logs',
    how: ['Paste an alert, a threat report, an email or raw logs.', 'Defanged indicators such as hxxp:// and evil[.]com are read correctly.', 'Leave "Defang output" on when you share the list, so nobody clicks a live link.', 'Copy the list, a CSV that is safe to open in Excel, or a ready-made Splunk or Microsoft Sentinel (KQL) search.'],
    checks: ['URLs, domains, IPv4 addresses and email addresses', 'MD5, SHA-1 and SHA-256 hashes, kept apart by length', 'CVE IDs, normalised to upper case', 'File names like invoice.exe are not mistaken for domains'],
    faq: [['What does defang mean?', 'Defanging rewrites an indicator so it cannot be clicked or resolved by accident: https://evil.com becomes hxxps://evil[.]com. Refanging turns it back.'],
      ['Can I search my SIEM for the results?', 'Yes. "Copy Splunk search" and "Copy KQL" build one query that looks for every indicator at once.'],
      ['Is the CSV safe to open in Excel?', 'Yes. Every cell is quoted and values that start with = + - or @ are escaped, so a malicious indicator cannot run as a formula.']] },
  { slug: 'evtx-viewer', src: 'evtx', nav: 'EVTX', name: 'EVTX viewer', evtx: true,
    title: 'EVTX Viewer Online: Windows Event Logs | DFIR Bench',
    desc: 'Open Windows .evtx event logs in your browser on Mac, Linux or Windows. Flags log clearing, password spraying, pass-the-hash and new services. Nothing uploaded.',
    ask: 'What happened on this Windows host?', input: '.evtx files: Security, System, Sysmon',
    how: ['Copy the logs from C:\\Windows\\System32\\winevt\\Logs, or export them from Event Viewer with Save All Events As.', 'Open or drop one or more .evtx files. They are parsed in your browser, about 50,000 events a second.', 'Start with the findings panel. Each finding filters the table to the events behind it.', 'Select any row to see every field, then copy the results as CSV or send them to the timeline builder.'],
    checks: ['Security log cleared (1102) and other logs cleared (104)', 'Password spraying and brute force from one IP, and a successful logon after them', 'Logon type 9 through seclogo, the pattern of mimikatz pass-the-hash', 'Encoded PowerShell, download cradles and other suspicious command lines (4688, Sysmon 1)', 'New services (7045, 4697), scheduled tasks (4698), new accounts (4720) and group changes'],
    faq: [['How do I open an EVTX file on a Mac or Linux?', 'Open this page and drop the file on it. The parser runs in the browser, so there is nothing to install and no Windows machine is needed.'],
      ['Are my event logs uploaded?', 'No. The file is read by your browser and the page cannot open any network connection. You can confirm this in your browser DevTools under Network.'],
      ['Does this replace Hayabusa or Chainsaw?', 'No. It is for fast triage when you cannot install tools. For a full sweep with Sigma rules, use Hayabusa or Chainsaw on the collected logs.'],
      ['How big a log can it open?', 'Logs of tens of thousands of events open in a second or two. Very large logs work but can pause the tab while they are read.']] },
  { slug: 'log-timeline-builder', src: 'timeline', nav: 'Timeline', name: 'Log timeline builder',
    title: 'Log Timeline Builder for Incident Response | DFIR Bench',
    desc: 'Merge syslog, web access logs, CSV exports and Windows events into one UTC timeline with quiet gaps marked. Free, runs in your browser, nothing uploaded.',
    ask: 'In what order did things happen across sources?', input: 'Log lines from any source',
    how: ['Paste lines from each log. Start each source with a line like ==> auth.log <==, which is what tail -n +1 *.log prints.', 'Every line with a timestamp is placed in time order and converted to UTC.', 'Use "Mark gaps over" to see quiet periods, which often mark when an attacker paused or logging stopped.', 'Send events from the EVTX viewer to add Windows activity to the same timeline.'],
    checks: ['ISO 8601 timestamps with or without a zone', 'Syslog (Dec  3 14:20:01), Apache and nginx access logs', 'US-style CSV exports (12/3/2026 2:20:01 PM)', 'Unix epoch seconds and milliseconds'],
    faq: [['Which time zone does the timeline use?', 'UTC. Timestamps with a zone are converted; timestamps without one are read as UTC.'],
      ['What about syslog lines with no year?', 'Set the year in the field under the log box. It defaults to the current year.']] },
  { slug: 'evidence-hasher', src: 'hash', nav: 'Hasher', name: 'Evidence hasher',
    title: 'File Hash Checker and Chain of Custody | DFIR Bench',
    desc: 'Get SHA-1, SHA-256 and SHA-512 hashes of any file and a chain-of-custody record you can copy into your case notes. Files never leave your computer.',
    ask: 'Can I prove this file has not changed?', input: 'Any file',
    how: ['Drop one or more evidence files, or choose them.', 'Fill in the case ID, exhibit, examiner and notes.', 'Copy the chain-of-custody record into your case notes or evidence log.', 'Hash the file again later: the same SHA-256 proves it has not changed.'],
    checks: ['SHA-1, SHA-256 and SHA-512 with the browser\'s built-in Web Crypto', 'File size and last-modified time', 'A plain-text custody record with signature lines'],
    faq: [['Why is there no MD5?', 'Browsers do not include MD5 in Web Crypto, and SHA-256 is the standard for evidence integrity and for lookups such as VirusTotal.'],
      ['Is there a size limit?', 'The file is hashed in memory, which suits files up to about 1 GB. Use a command-line tool for full disk images.']] },
  { slug: 'jwt-decoder', src: 'jwt', nav: 'JWT', name: 'JWT decoder',
    title: 'JWT Decoder with Security Checks | DFIR Bench',
    desc: 'Decode a JSON Web Token from a log or proxy capture and check it for alg none, missing expiry, key URL headers and injected kid values. Nothing is uploaded.',
    ask: 'What does this token claim, and is it safe?', input: 'A JWT or Bearer header',
    how: ['Paste the token, with or without the Bearer prefix.', 'Read the findings, then the decoded header and payload.', 'Times are shown in your local time.'],
    checks: ['alg "none" and empty signatures', 'Missing, past or future exp, nbf and iat claims', 'jku and x5u key URLs in the header', 'kid values with path or quote characters'],
    faq: [['Does it verify the signature?', 'No. Verifying needs the signing key, and you should not paste production secrets into any website.'],
      ['Is it safe to paste a live token?', 'The token is decoded in your browser and never sent anywhere, but treat any exposed live token as compromised and revoke it.']] },
];

// ---------- Windows event ID reference ----------
const EVENTS = [
  { id: 4624, name: 'An account was successfully logged on', log: 'Security',
    what: 'Logged on the machine that was logged on to, every time a session is created. The logon type tells you how the user arrived, and the network fields tell you from where.',
    fields: [['TargetUserName / TargetDomainName', 'The account that logged on'], ['LogonType', 'How: 2 interactive, 3 network, 10 RDP, 9 new credentials (see the table of logon types)'], ['IpAddress / WorkstationName', 'Where the logon came from, for network and RDP logons'], ['LogonProcessName / AuthenticationPackageName', 'NtLmSsp or Kerberos for network logons, seclogo for runas'], ['TargetLogonId', 'Ties the session to later events such as 4672 and 4634']],
    why: ['Type 10 from an unexpected IP is an RDP session to explain.', 'Type 3 logons to many hosts from one account in a short time suggest lateral movement.', 'Type 9 with LogonProcessName seclogo matches mimikatz sekurlsa::pth (pass-the-hash) and also runas /netonly.', 'A 4624 right after a burst of 4625 from the same IP means the guessing may have worked.'],
    flags: 'Flags RDP logons, logon type 9 through seclogo, and a successful logon after password spraying or brute force from the same IP.' },
  { id: 4625, name: 'An account failed to log on', log: 'Security',
    what: 'Logged for every failed logon. The Status and SubStatus codes say why it failed, which separates a wrong password from a user that does not exist.',
    fields: [['TargetUserName', 'The account that was tried'], ['IpAddress / WorkstationName', 'The source of the attempt'], ['LogonType', 'How the logon was attempted'], ['Status / SubStatus', '0xC000006A wrong password, 0xC0000064 no such user, 0xC0000234 locked out, 0xC0000072 disabled, 0xC0000071 password expired']],
    why: ['Many failures for many accounts from one IP is password spraying.', 'Many failures for one account is brute force, and may end in a 4740 lockout.', '0xC0000064 for names that look like a list (admin, test, backup) means someone is guessing usernames.'],
    flags: 'Groups failures by source IP and flags password spraying (5 or more accounts) and brute force (10 or more failures), then checks for a later successful logon from the same IP.' },
  { id: 4648, name: 'A logon was attempted using explicit credentials', log: 'Security',
    what: 'Logged when a process logs on with credentials it was given rather than the current user\'s, for example runas, a mapped drive with another account, or tools such as PsExec with -u.',
    fields: [['SubjectUserName', 'The user running the process'], ['TargetUserName', 'The credentials that were used'], ['TargetServerName', 'Where they were used'], ['ProcessName', 'The program that used them']],
    why: ['A workstation user supplying admin credentials to remote servers is worth a look.', 'Unusual ProcessName values (powershell.exe, cmd.exe, a tool in Temp) point at hands-on-keyboard activity.'],
    flags: 'Lists every 4648 as an informational finding so you can review them together.' },
  { id: 4672, name: 'Special privileges assigned to new logon', log: 'Security',
    what: 'Logged right after a logon when the session receives sensitive privileges such as SeDebugPrivilege or SeBackupPrivilege. In practice it marks admin-equivalent logons.',
    fields: [['SubjectUserName', 'The account that received the privileges'], ['SubjectLogonId', 'Matches TargetLogonId in the 4624 that started the session'], ['PrivilegeList', 'The privileges granted']],
    why: ['Admin logons by service or user accounts that should not be admins.', 'SeDebugPrivilege is what credential dumping tools need.'], flags: null },
  { id: 4688, name: 'A new process has been created', log: 'Security',
    what: 'Logged for every process start when process creation auditing is on. The command line is only included if the policy "Include command line in process creation events" is enabled.',
    fields: [['NewProcessName', 'Full path of the new program'], ['CommandLine', 'Its arguments, if command line logging is on'], ['ParentProcessName', 'What started it (Windows 10 and later)'], ['SubjectUserName', 'Who ran it']],
    why: ['Encoded PowerShell (-enc), download cradles and LOLBins such as certutil -urlcache are classic attacker tradecraft.', 'Office apps or browsers starting cmd.exe or powershell.exe often mean a malicious document or exploit.', 'vssadmin delete shadows is a ransomware precursor.'],
    flags: 'Flags suspicious command lines: encoded PowerShell, FromBase64String, DownloadString, IEX, certutil -urlcache, bitsadmin /transfer, mshta with a URL, rundll32 javascript:, vssadmin delete shadows, wevtutil cl, hidden windows and whoami /all. Sysmon event 1 is checked the same way.' },
  { id: 4697, name: 'A service was installed in the system', log: 'Security',
    what: 'The Security log record of a new service, logged when "Audit Security System Extension" is enabled. The System log records the same thing as 7045.',
    fields: [['ServiceName', 'The new service'], ['ServiceFileName', 'The program it runs'], ['ServiceStartType / ServiceAccount', 'When it starts and as whom']],
    why: ['Services are a common way to persist and to run code as SYSTEM.', 'Random names, or binaries in Temp, ProgramData or user folders, are red flags. PsExec installs PSEXESVC.'],
    flags: 'Flags every new service (4697 and 7045).' },
  { id: 7045, name: 'A service was installed in the system', log: 'System (Service Control Manager)',
    what: 'Logged in the System log whenever a service is created. It is on by default, which makes it one of the most reliable persistence records on a Windows host.',
    fields: [['ServiceName', 'The new service'], ['ImagePath', 'The command it runs'], ['StartType', 'Auto start means it survives reboots'], ['AccountName', 'LocalSystem means it runs with full privileges']],
    why: ['PsExec, Impacket and many remote access tools create services to run code.', 'ImagePath values containing cmd /c, powershell or a path in ProgramData or Temp deserve a close look.'],
    flags: 'Flags every new service (7045 and 4697).' },
  { id: 4698, name: 'A scheduled task was created', log: 'Security',
    what: 'Logged when a scheduled task is created and "Audit Other Object Access Events" is enabled. TaskContent holds the full task XML, including the command it runs.',
    fields: [['TaskName', 'The task path and name'], ['TaskContent', 'The task XML: triggers and the command'], ['SubjectUserName', 'Who created it']],
    why: ['Scheduled tasks are one of the most common persistence methods.', 'Tasks named to look like Windows tasks, but running from user folders, are a common trick.'],
    flags: 'Flags every new scheduled task.' },
  { id: 4719, name: 'System audit policy was changed', log: 'Security',
    what: 'Logged when the audit policy changes, including when auditing is turned off for a category.',
    fields: [['SubjectUserName', 'Who changed it'], ['CategoryId / SubcategoryGuid', 'Which audit category changed'], ['AuditPolicyChanges', 'What was added or removed']],
    why: ['Attackers turn off auditing to stop new events being logged.', 'Outside a planned change it should be explained.'], flags: 'Flags every audit policy change.' },
  { id: 4720, name: 'A user account was created', log: 'Security',
    what: 'Logged when a local or domain account is created. On a domain, look for it on domain controllers.',
    fields: [['TargetUserName', 'The new account'], ['SubjectUserName', 'Who created it']],
    why: ['Attackers create accounts for persistence, often with names like support or helpdesk.', 'Check whether a 4732 or 4728 adding it to an admin group follows.'], flags: 'Flags every new account.' },
  { id: 4728, name: 'A member was added to a security-enabled global group', log: 'Security',
    what: 'Logged on domain controllers when a member is added to a global group such as Domain Admins.',
    fields: [['MemberName / MemberSid', 'Who was added'], ['TargetUserName', 'The group'], ['SubjectUserName', 'Who added them']],
    why: ['Additions to Domain Admins, Enterprise Admins or other privileged groups are high priority.'], flags: 'Flags group additions (4728, 4732, 4756).' },
  { id: 4732, name: 'A member was added to a security-enabled local group', log: 'Security',
    what: 'Logged when a member is added to a local group, such as the Administrators group on a workstation or server.',
    fields: [['MemberName / MemberSid', 'Who was added'], ['TargetUserName', 'The group, for example Administrators'], ['SubjectUserName', 'Who added them']],
    why: ['A new account followed by 4732 to Administrators is a common persistence pattern.'], flags: 'Flags group additions (4728, 4732, 4756).' },
  { id: 4740, name: 'A user account was locked out', log: 'Security',
    what: 'Logged on domain controllers (and locally for local accounts) when an account passes the lockout threshold. TargetDomainName holds the computer the bad passwords came from.',
    fields: [['TargetUserName', 'The locked account'], ['TargetDomainName', 'The caller computer name']],
    why: ['Lockouts often follow brute force.', 'Many lockouts at once suggest password spraying that went over the threshold.'], flags: 'Flags every lockout.' },
  { id: 4768, name: 'A Kerberos authentication ticket (TGT) was requested', log: 'Security (domain controllers)',
    what: 'Logged on domain controllers when an account asks for a ticket-granting ticket, which is the first step of a Kerberos logon.',
    fields: [['TargetUserName', 'The account'], ['IpAddress', 'The client'], ['TicketEncryptionType', '0x12 AES256 is normal; 0x17 RC4 is weaker and worth noting'], ['PreAuthType', '0 means pre-authentication was not required']],
    why: ['PreAuthType 0 marks accounts open to AS-REP roasting.', 'RC4 requests from modern clients can indicate downgrade attempts.'], flags: null },
  { id: 4769, name: 'A Kerberos service ticket was requested', log: 'Security (domain controllers)',
    what: 'Logged on domain controllers for every service ticket request. It is very common, so it is useful mainly in aggregate.',
    fields: [['ServiceName', 'The service account the ticket is for'], ['TargetUserName', 'Who asked'], ['TicketEncryptionType', '0x17 means RC4']],
    why: ['One account requesting RC4 tickets for many different services in a short time is a Kerberoasting signal.'], flags: null },
  { id: 4771, name: 'Kerberos pre-authentication failed', log: 'Security (domain controllers)',
    what: 'The Kerberos equivalent of a failed logon, logged on domain controllers.',
    fields: [['TargetUserName', 'The account'], ['IpAddress', 'The client'], ['Status', '0x18 means a wrong password']],
    why: ['Status 0x18 for many accounts from one IP is password spraying against the domain.'], flags: null },
  { id: 4776, name: 'The computer attempted to validate the credentials for an account', log: 'Security',
    what: 'Logged when NTLM credentials are checked, on the domain controller for domain accounts and on the local machine for local accounts.',
    fields: [['TargetUserName', 'The account'], ['Workstation', 'The client computer name'], ['Status', '0x0 success; 0xC000006A wrong password; 0xC0000064 no such user']],
    why: ['NTLM use where Kerberos is expected can point at pass-the-hash or legacy tools.', 'Failures across many accounts show NTLM password spraying.'], flags: null },
  { id: 5140, name: 'A network share object was accessed', log: 'Security',
    what: 'Logged when a share is accessed over the network, if "Audit File Share" is enabled.',
    fields: [['ShareName', 'For example \\\\*\\ADMIN$ or \\\\*\\C$'], ['IpAddress', 'Who connected'], ['SubjectUserName', 'With which account']],
    why: ['ADMIN$ and C$ access from workstations is a common lateral movement pattern, often with PsExec.'], flags: null },
  { id: 1102, name: 'The audit log was cleared', log: 'Security',
    what: 'Logged as the first event in the new Security log whenever it is cleared. It cannot be turned off, so it survives the clearing it records.',
    fields: [['SubjectUserName / SubjectDomainName', 'Who cleared the log']],
    why: ['Clearing the Security log is a strong sign someone is hiding activity (MITRE ATT&CK T1070.001).', 'Look at what happened right before, in other logs that were not cleared.'], flags: 'Flags every 1102 as high severity.' },
  { id: 104, name: 'The event log was cleared', log: 'System (Eventlog)',
    what: 'Logged in the System log when a log other than Security is cleared, for example System or a PowerShell log.',
    fields: [['Channel', 'Which log was cleared'], ['SubjectUserName', 'Who cleared it']],
    why: ['Attackers often clear several logs together; 104 shows which ones besides Security.'], flags: 'Flags 104 from the Eventlog provider as high severity.' },
  { id: 4104, name: 'PowerShell script block logging', log: 'Microsoft-Windows-PowerShell/Operational',
    what: 'Records the script code PowerShell runs, after it has been decoded. When script block logging is not fully enabled, Windows still logs blocks it considers suspicious as warnings.',
    fields: [['ScriptBlockText', 'The code that ran'], ['ScriptBlockId', 'Joins a long script split over several events'], ['Path', 'The script file, if any']],
    why: ['It shows the real code behind -EncodedCommand and obfuscated loaders.', 'Search it for Invoke-Expression, DownloadString, Net.WebClient and AMSI bypass strings.'], flags: null },
];
const LOGON_ROWS = [[2, 'Interactive', 'At the keyboard'], [3, 'Network', 'File shares, remote tools, most lateral movement'], [4, 'Batch', 'Scheduled tasks'], [5, 'Service', 'Services starting'], [7, 'Unlock', 'Unlocking a locked session'], [8, 'Network cleartext', 'Password sent in clear, for example IIS basic auth'], [9, 'New credentials', 'runas /netonly, and mimikatz pass-the-hash'], [10, 'Remote interactive', 'Remote Desktop'], [11, 'Cached interactive', 'Logon with cached domain credentials, no DC reachable']];
const evSlug = e => `windows-event-id/${e.id}`;

// ---------- Shared pieces ----------
const LOGO = `<svg width="30" height="30" viewBox="0 0 30 30" aria-hidden="true"><path d="M5 3h14l6 6v18H5z" fill="#fbfcfc" stroke="#1b2026" stroke-width="2"/><path d="M5 10h20v5H5z" fill="#c8102e"/><path d="M9 20h12M9 24h8" stroke="#1b2026" stroke-width="2" stroke-linecap="round"/></svg>`;
const CUP = `<svg width="20" height="20" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 8h13v6a5 5 0 0 1-5 5H9a5 5 0 0 1-5-5z" fill="none" stroke="currentColor" stroke-width="2"/><path d="M17 10h1.5a2.5 2.5 0 0 1 0 5H17" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8 3c0 1.5 1.5 1.5 1.5 3M12 3c0 1.5 1.5 1.5 1.5 3" stroke="currentColor" stroke-width="1.6" fill="none" stroke-linecap="round"/></svg>`;

function page({ slug, title, desc, body, css = [], scripts = [], ld = [], current = '', noindex = false }) {
  const depth = slug ? slug.split('/').length : 0, r = '../'.repeat(depth);
  const url = BASE + '/' + (slug ? slug + '/' : '');
  const nav = [...TOOLS.map(t => [t.slug, t.nav]), ['windows-event-ids', 'Event IDs']]
    .map(([s, n]) => `<a href="${r}${s}/"${current === s ? ' aria-current="page"' : ''}>${n}</a>`).join('');
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${CSP}">
<title>${esc(title)}</title>
<meta name="description" content="${esc(desc)}">
${noindex ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${url}">`}
<meta property="og:type" content="website">
<meta property="og:site_name" content="DFIR Bench">
<meta property="og:title" content="${esc(title)}">
<meta property="og:description" content="${esc(desc)}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="${BASE}/og.png">
<meta name="twitter:card" content="summary_large_image">
<meta name="theme-color" content="#1b2026">
<link rel="icon" href="${r}favicon.svg" type="image/svg+xml">
<link rel="preload" href="${r}assets/fonts/archivo-latin.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${r}assets/site.css">
${css.map(c => `<link rel="stylesheet" href="${r}assets/${c}">`).join('\n')}
${ld.map(o => `<script type="application/ld+json">${JSON.stringify(o).replace(/</g, '\\u003c')}</script>`).join('\n')}
</head>
<body>
<header class="top"><div class="wrap">
  <a class="logo" href="${r || './'}">${LOGO}DFIR Bench</a>
  <nav class="links" aria-label="Tools">${nav}</nav>
  <a class="coffee" href="${COFFEE}" rel="noopener">${CUP}Buy me a coffee</a>
</div></header>
${body(r)}
<footer class="foot">
  <div class="wrap brew">
    <div><h2>Free for every analyst, funded by people who use it</h2>
    <p>DFIR Bench has no ads, accounts or tracking. If it saved you time during an incident, a coffee keeps it going. Companies can sponsor a tool page.</p></div>
    <div class="row" style="display:flex;gap:10px;flex-wrap:wrap"><a class="coffee" href="${COFFEE}" rel="noopener">${CUP}Buy me a coffee</a><a class="cta" href="${r}sponsor/" style="color:#fff">Sponsor a tool</a></div>
  </div>
  <div class="wrap foot-links">
    <a href="${REPO}">Source on GitHub</a><a href="${r}privacy/">Privacy and how to verify it</a><a href="${r}windows-event-ids/">Windows event ID reference</a><a href="${r}sponsor/">Sponsorship</a><a href="${r}llms.txt">llms.txt</a>
    <span>Made by <a href="${AUTHOR.url}">${AUTHOR.name}</a></span>
  </div>
</footer>
${scripts.map(s => `<script src="${r}${s}"></script>`).join('\n')}
</body>
</html>
`;
  const file = path.join(OUT, slug, 'index.html');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, html);
  return url;
}

const faqLd = faq => ({ '@context': 'https://schema.org', '@type': 'FAQPage', mainEntity: faq.map(([q, a]) => ({ '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: a } })) });
const crumbLd = items => ({ '@context': 'https://schema.org', '@type': 'BreadcrumbList', itemListElement: items.map(([n, u], i) => ({ '@type': 'ListItem', position: i + 1, name: n, item: BASE + u })) });
const faqHtml = faq => faq.map(([q, a]) => `<details class="qa"><summary>${esc(q)}</summary><p>${esc(a)}</p></details>`).join('');
const sponsorSlot = r => `<aside class="sponsor-slot" aria-label="Sponsor"><strong>This sponsor slot is open.</strong> Reach incident responders while they work, with no tracking. <a href="${r}sponsor/">Sponsor this tool</a></aside>`;

// ---------- Build ----------
fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });
for (const f of ['lib.js', 'favicon.svg', 'og.png']) if (fs.existsSync(path.join(__dirname, f))) fs.copyFileSync(path.join(__dirname, f), path.join(OUT, f));
fs.cpSync(path.join(__dirname, 'assets'), path.join(OUT, 'assets'), { recursive: true });
fs.cpSync(path.join(__dirname, 'vendor'), path.join(OUT, 'vendor'), { recursive: true });
const urls = [];

// Tool pages
for (const t of TOOLS) {
  const tool = fs.readFileSync(path.join(__dirname, 'src', t.src + '.html'), 'utf8');
  const others = TOOLS.filter(o => o !== t);
  urls.push(page({
    slug: t.slug, title: t.title, desc: t.desc, current: t.slug, css: ['tools.css'],
    scripts: [...(t.evtx ? ['vendor/winevtx.js'] : []), 'lib.js', 'assets/app.js'],
    ld: [{ '@context': 'https://schema.org', '@type': 'WebApplication', name: `${t.name} (DFIR Bench)`, url: `${BASE}/${t.slug}/`, description: t.desc,
      applicationCategory: 'SecurityApplication', operatingSystem: 'Any (runs in the browser)', offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      author: { '@type': 'Person', name: AUTHOR.name, url: AUTHOR.url } }, faqLd(t.faq), crumbLd([['DFIR Bench', '/'], [t.name, `/${t.slug}/`]])],
    body: r => `<main>
<p class="crumbs"><a href="${r || './'}">DFIR Bench</a> / ${esc(t.name)}</p>
${tool}
${sponsorSlot(r)}
<div class="guide prose">
  <h2>How to use the ${esc(t.name.toLowerCase())}</h2>
  <ol>${t.how.map(s => `<li>${esc(s)}</li>`).join('')}</ol>
  <h2>What it checks</h2>
  <ul>${t.checks.map(s => `<li>${esc(s)}</li>`).join('')}</ul>
  ${t.evtx ? `<p>Each detection is explained in the <a href="${r}windows-event-ids/">Windows event ID reference</a>.</p>` : ''}
  <h2>Questions</h2>
  ${faqHtml(t.faq)}
  <h2>Other tools</h2>
  <ul class="related">${others.map(o => `<li><a href="${r}${o.slug}/">${esc(o.name)}</a></li>`).join('')}</ul>
</div>
</main>`,
  }));
}

// Event ID pages and index
for (const e of EVENTS) {
  const desc = `Windows Event ID ${e.id}: ${e.name.toLowerCase()}. Key fields, what it means in an investigation, and how to find it in a .evtx log.`.slice(0, 158);
  const related = EVENTS.filter(x => x !== e).slice(0, 40);
  urls.push(page({
    slug: evSlug(e), title: (t => t.length <= 65 ? t : `Windows Event ID ${e.id} Explained | DFIR Bench`)(`Event ID ${e.id}: ${e.name} | DFIR Bench`),
    desc, current: 'windows-event-ids',
    ld: [{ '@context': 'https://schema.org', '@type': 'TechArticle', headline: `Windows Event ID ${e.id}: ${e.name}`, description: desc, url: `${BASE}/${evSlug(e)}/`,
      author: { '@type': 'Person', name: AUTHOR.name, url: AUTHOR.url }, about: 'Windows event logging' }, crumbLd([['DFIR Bench', '/'], ['Windows event IDs', '/windows-event-ids/'], [String(e.id), `/${evSlug(e)}/`]])],
    body: r => `<main class="wrap" style="padding-block:28px">
<p class="crumbs"><a href="${r}">DFIR Bench</a> / <a href="${r}windows-event-ids/">Windows event IDs</a> / ${e.id}</p>
<article class="prose">
  <h1 style="font-size:clamp(30px,4vw,44px)">Event ID ${e.id}: ${esc(e.name)}</h1>
  <p style="color:var(--mute);margin-top:10px">Log: ${esc(e.log)}</p>
  <p>${esc(e.what)}</p>
  <h2>Key fields</h2>
  <table><thead><tr><th>Field</th><th>Meaning</th></tr></thead><tbody>${e.fields.map(([f, m]) => `<tr><td><code>${esc(f)}</code></td><td>${esc(m)}</td></tr>`).join('')}</tbody></table>
  <h2>Why it matters in an investigation</h2>
  <ul>${e.why.map(w => `<li>${esc(w)}</li>`).join('')}</ul>
  <h2>In DFIR Bench</h2>
  <p>${e.flags ? esc(e.flags) + ' ' : ''}Open your logs in the <a href="${r}evtx-viewer/">EVTX viewer</a> and search for <code>${e.id}</code> to list every ${e.id} event with its fields. The file is read in your browser and never uploaded.</p>
  <h2>Related event IDs</h2>
  <ul class="related">${related.map(x => `<li><a href="${r}${evSlug(x)}/">${x.id}</a></li>`).join('')}</ul>
</article>
</main>`,
  }));
}
urls.push(page({
  slug: 'windows-event-ids', title: 'Windows Security Event IDs for Incident Response | DFIR Bench', current: 'windows-event-ids',
  desc: 'The Windows event IDs that matter in an investigation: logons, failures, process creation, services, scheduled tasks, log clearing, Kerberos, logon types.',
  ld: [crumbLd([['DFIR Bench', '/'], ['Windows event IDs', '/windows-event-ids/']])],
  body: r => `<main class="wrap" style="padding-block:28px">
<p class="crumbs"><a href="${r}">DFIR Bench</a> / Windows event IDs</p>
<article class="prose">
  <h1 style="font-size:clamp(30px,4vw,44px)">Windows event IDs for incident response</h1>
  <p style="margin-top:12px">These are the Windows events that answer the first questions in most investigations: who logged on, from where, what ran, what was installed and whether someone tried to hide it. Open your .evtx files in the <a href="${r}evtx-viewer/">EVTX viewer</a> to search them.</p>
  <h2>Event IDs</h2>
  <table><thead><tr><th>ID</th><th>Event</th><th>Log</th></tr></thead><tbody>${EVENTS.slice().sort((a, b) => a.id - b.id).map(e => `<tr><td><a href="${r}${evSlug(e)}/">${e.id}</a></td><td>${esc(e.name)}</td><td>${esc(e.log)}</td></tr>`).join('')}</tbody></table>
  <h2>Logon types</h2>
  <p>The LogonType field in <a href="${r}windows-event-id/4624/">4624</a> and <a href="${r}windows-event-id/4625/">4625</a> says how a logon happened.</p>
  <table><thead><tr><th>Type</th><th>Name</th><th>Typical cause</th></tr></thead><tbody>${LOGON_ROWS.map(([n, a, b]) => `<tr><td>${n}</td><td>${a}</td><td>${b}</td></tr>`).join('')}</tbody></table>
</article>
</main>`,
}));

// Sponsor, privacy, 404
urls.push(page({
  slug: 'sponsor', title: 'Sponsor DFIR Bench | Reach incident responders', current: '',
  desc: 'Sponsor a DFIR Bench tool page and reach SOC analysts and incident responders while they work. A plain link and logo, no tracking scripts, no cookies.',
  body: r => `<main class="wrap" style="padding-block:28px"><article class="prose">
  <h1 style="font-size:clamp(30px,4vw,44px)">Sponsor DFIR Bench</h1>
  <p style="margin-top:12px">DFIR Bench is free and will stay free. Sponsors keep it that way, and in return reach the people who use it: SOC analysts, incident responders, threat hunters and security students, at the moment they are investigating.</p>
  <h2>What a sponsor gets</h2>
  <ul><li>Your name, a one-line message and a link in the sponsor slot of one tool page, or all of them.</li><li>A mention in launch posts and the project README.</li><li>A good fit for EDR, SIEM, DFIR training, threat intel and security hiring.</li></ul>
  <h2>What sponsors do not get</h2>
  <p>No tracking scripts, pixels or cookies. The sponsor slot is a plain link, because the site's security policy blocks every network request, and that promise is the reason analysts trust it.</p>
  <h2>Get in touch</h2>
  <p>Message ${AUTHOR.name} through <a href="${COFFEE}" rel="noopener">Buy Me a Coffee</a> or his <a href="${AUTHOR.url}">portfolio</a>. Early sponsors get launch pricing.</p>
</article></main>`,
}));
urls.push(page({
  slug: 'privacy', title: 'Privacy: Nothing You Analyze Is Uploaded | DFIR Bench', current: '',
  desc: 'DFIR Bench processes everything in your browser. The Content-Security-Policy blocks every network request. Here is what that means and how to check it yourself.',
  body: r => `<main class="wrap" style="padding-block:28px"><article class="prose">
  <h1 style="font-size:clamp(30px,4vw,44px)">Privacy, and how to check it yourself</h1>
  <p style="margin-top:12px">Everything you paste or drop into DFIR Bench is processed by JavaScript in your browser tab. Nothing is sent to a server, because the page is not allowed to send anything.</p>
  <h2>The policy that enforces it</h2>
  <p>Every page is served with this Content-Security-Policy. <code>connect-src 'none'</code> stops fetch, XHR and WebSockets; <code>form-action 'none'</code> stops form posts; <code>script-src 'self'</code> stops scripts from anywhere else.</p>
  <pre>${esc(CSP)}</pre>
  <h2>Check it in three steps</h2>
  <ol><li>Open DevTools (F12) and select the Network tab.</li><li>Use any tool with real data: drop an .evtx file, paste headers.</li><li>You will see the page's own files load once, and no request after that. In the Console, <code>fetch('https://example.com')</code> is refused.</li></ol>
  <h2>What the host sees</h2>
  <p>The site is hosted on Vercel, which, like any web host, receives the standard request for each page: your IP address, browser and the page path. There are no cookies, analytics scripts, ads or third-party fonts.</p>
  <h2>Source</h2>
  <p>The tool code (<a href="${r}lib.js">lib.js</a> and <a href="${r}assets/app.js">app.js</a>) is served unminified, so you can read exactly what runs. The full source is on <a href="${REPO}">GitHub</a>. The EVTX parser is <a href="https://github.com/doracpphp/winevtx">winevtx</a> (MIT).</p>
</article></main>`,
}));
page({ slug: '404', noindex: true, title: 'Page not found | DFIR Bench', desc: 'This page does not exist.', current: '',
  body: r => `<main class="wrap" style="padding-block:48px"><div class="prose"><h1>This page does not exist</h1><p style="margin-top:12px">Pick a tool below, or start from the <a href="/">home page</a>.</p><ul class="related">${TOOLS.map(t => `<li><a href="/${t.slug}/">${esc(t.name)}</a></li>`).join('')}</ul></div></main>` });
fs.renameSync(path.join(OUT, '404', 'index.html'), path.join(OUT, '404.html'));
fs.rmdirSync(path.join(OUT, '404'));

// Home
const HOME_FAQ = [
  ['Is DFIR Bench really free?', 'Yes. There is no account, no limit and no paid tier. It is funded by sponsors and by people who buy the author a coffee.'],
  ['Is my evidence uploaded anywhere?', 'No. Every tool runs in your browser, and the page\'s Content-Security-Policy makes the browser refuse any network request. You can check it in DevTools.'],
  ['Can I use it on a Mac or Linux?', 'Yes. It runs in any modern browser. That includes opening Windows .evtx files on a Mac or Linux machine.'],
  ['Does it replace Hayabusa, Chainsaw or Eric Zimmerman\'s tools?', 'No. It is for fast triage when you cannot install software, or need an answer in minutes. Use those tools for a full sweep.'],
  ['Who makes it?', `${AUTHOR.name}, a cybersecurity engineer focused on digital forensics and incident response.`],
];
urls.unshift(page({
  slug: '', title: 'DFIR Bench: Free Incident Response Tools, No Uploads', css: ['home.css'],
  desc: 'Free incident response tools that run in your browser: EVTX viewer with attack detection, email header analyzer, IOC extractor, timeline and file hashing.',
  ld: [{ '@context': 'https://schema.org', '@type': 'WebSite', name: 'DFIR Bench', url: BASE + '/', description: 'Free, browser-only digital forensics and incident response tools.', author: { '@type': 'Person', name: AUTHOR.name, url: AUTHOR.url } }, faqLd(HOME_FAQ)],
  body: r => fs.readFileSync(path.join(__dirname, 'src', 'home.html'), 'utf8')
    .replace('{{TOOLS}}', TOOLS.map(t => `<li><a href="${t.slug}/"><span class="t-name">${esc(t.name)}</span><span class="t-ask">${esc(t.ask)}</span><span class="t-in">${esc(t.input)}</span></a></li>`).join(''))
    .replace('{{FAQ}}', faqHtml(HOME_FAQ))
    .replace('{{CSP}}', esc(CSP))
    .replace(/\{\{COFFEE\}\}/g, COFFEE),
}));

// Crawl files
const today = new Date().toISOString().slice(0, 10);
fs.writeFileSync(path.join(OUT, 'sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map(u => `  <url><loc>${u}</loc><lastmod>${today}</lastmod></url>`).join('\n')}\n</urlset>\n`);
fs.writeFileSync(path.join(OUT, 'robots.txt'), `# Search engines and AI assistants are welcome to read every page.\nUser-agent: *\nAllow: /\n\nUser-agent: ClaudeBot\nAllow: /\n\nUser-agent: GPTBot\nAllow: /\n\nUser-agent: OAI-SearchBot\nAllow: /\n\nUser-agent: PerplexityBot\nAllow: /\n\nUser-agent: Google-Extended\nAllow: /\n\nUser-agent: Applebot-Extended\nAllow: /\n\nSitemap: ${BASE}/sitemap.xml\n`);
fs.writeFileSync(path.join(OUT, 'llms.txt'), `# DFIR Bench

> Free digital forensics and incident response (DFIR) tools that run entirely in the browser. Nothing is uploaded: every page's Content-Security-Policy (connect-src 'none') makes the browser refuse network requests. No account, no limits. Made by ${AUTHOR.name} (${AUTHOR.url}).

## Tools
${TOOLS.map(t => `- [${t.name}](${BASE}/${t.slug}/): ${t.desc}`).join('\n')}

## Reference
- [Windows event IDs for incident response](${BASE}/windows-event-ids/): logons, failed logons, process creation, services, scheduled tasks, log clearing, Kerberos, and logon types.
${EVENTS.map(e => `- [Event ID ${e.id}](${BASE}/${evSlug(e)}/): ${e.name}`).join('\n')}

## About
- [Privacy and how to verify it](${BASE}/privacy/)
- [Sponsorship](${BASE}/sponsor/)
- Funding: sponsors and Buy Me a Coffee (${COFFEE}). Free for everyone.
`);
console.log(`built ${urls.length} pages into dist/ for ${BASE}`);

// Self-check: every indexable page has one h1, a title of 65 characters or less, a description of 160 or less, and a canonical URL.
for (const u of urls) {
  const f = path.join(OUT, u.slice(BASE.length + 1), 'index.html'), h = fs.readFileSync(f, 'utf8');
  const title = h.match(/<title>(.*?)<\/title>/)[1], desc = h.match(/name="description" content="(.*?)"/)[1];
  const problems = [(h.match(/<h1[\s>]/g) || []).length !== 1 && 'h1 count', title.length > 65 && `title ${title.length}`, desc.length > 160 && `description ${desc.length}`, !h.includes('rel="canonical"') && 'canonical'].filter(Boolean);
  if (problems.length) { console.error('SEO check failed for', u, problems); process.exitCode = 1; }
}
