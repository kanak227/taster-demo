// Turns a result into JSON, a Markdown summary and one annotation.
// Every value here may come from a hostile target, so all of it is cleaned.

const HEADLINES = {
  clean: 'Nothing suspicious found',
  blocked: 'Blocked: it touched fake credentials',
  ask: 'A person needs to decide',
  untested: 'Not fully tested, so this is not a pass',
  breaks: 'The new version breaks this project',
};

const NEXT = {
  clean: 'You can continue. Malware that waits or detects the VM can still get past this test.',
  blocked: 'Do not install or run this.',
  ask: 'Check the findings below. If the behaviour is expected, add an exception with a reason to allow.json.',
  untested: 'Fix the cause and test again.',
  breaks: 'Fix the code that uses this package, then push to the same pull request.',
};

/** Remove control, formatting and line-break characters, then shorten. */
export function clean(value, max = 200) {
  const text = String(value ?? '').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]+/gu, ' ').trim();
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/** Keep line breaks as " | " so an extract can never start a line with "::". */
export function extract(text, max = 2000) {
  const plain = String(text ?? '').replace(/\x1b\[[0-9;]*[A-Za-z]/g, '').split(/\r?\n/).map((l) => clean(l, 400)).filter(Boolean).join(' | ');
  return plain.length > max ? plain.slice(-max) : plain;
}

const code = (value) => `\`${clean(value).replace(/`/g, "'")}\``;

export function buildReport({ mode, lockHash = null, result, compatibility = {}, untrustedOutput = [], hosts = [] }) {
  return {
    schema: 1,
    mode,
    verdict: result.verdict,
    lockHash,
    findings: result.findings.slice(0, 100).map((f) => ({
      level: f.level, rule: f.rule, package: f.package === null ? null : clean(f.package), phase: f.phase, detail: clean(f.detail),
    })),
    compatibility: { build: 'none', typecheck: 'none', test: 'none', ...compatibility },
    hosts: [...new Set(hosts.map((h) => clean(h)))].slice(0, 200),
    notes: [...result.notes.slice(0, 50).map((n) => clean(n)),
      ...(result.findings.length > 100 ? [`${result.findings.length - 100} more findings are not shown`] : [])],
    untrustedOutput: untrustedOutput.slice(0, 10).map((o) => ({ step: clean(o.step), text: extract(o.text) })),
  };
}

export function renderSummary(report) {
  const lines = [`## Taster: ${HEADLINES[report.verdict]}`, '', `Verdict: \`${report.verdict}\`. ${NEXT[report.verdict]}`, ''];
  if (report.findings.length) {
    lines.push('| Result | Package | When | What happened |', '| --- | --- | --- | --- |');
    for (const f of report.findings.slice(0, 20)) {
      const cells = [f.level, f.package ? code(f.package) : 'the project', f.phase ?? '-', code(f.detail)];
      lines.push(`| ${cells.map((c) => c.replace(/\|/g, '\\|')).join(' | ')} |`);
    }
    if (report.findings.length > 20) lines.push('', `${report.findings.length - 20} more in \`report.json\`.`);
  }
  if (report.notes.length) lines.push('', ...report.notes.slice(0, 10).map((n) => `- ${code(n)}`));
  return lines.join('\n');
}

/** Everything the check prints. Target output is never included, only mentioned. */
export function renderLog(report) {
  const first = report.findings[0];
  const lines = ['::sandbox-summary::', renderSummary(report), '::end-sandbox-summary::'];
  if (report.verdict !== 'clean') {
    const who = first?.package ? `${clean(first.package)}: ` : '';
    lines.push(`::error::Taster ${report.verdict}: ${who}${clean(first?.detail ?? HEADLINES[report.verdict])}`);
  }
  if (report.untrustedOutput.length) lines.push('Error output from the target is in untrustedOutput in report.json.');
  return lines.join('\n');
}
