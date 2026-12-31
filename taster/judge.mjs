// Fixed rules that turn events into a verdict. Pure: no files, network or clock.

const ORDER = ['blocked', 'ask', 'untested', 'breaks'];
const LOOPBACK = /^(127\.|::1$|0\.0\.0\.0$|::$)/;
const LOCAL_NAMES = new Set(['localhost', 'localhost.localdomain']);

const nameOf = (pkg) => (pkg ? pkg.replace(/(.)@[^@/]*$/, '$1') : null);
const within = (path, parent) => path === parent || path.startsWith(`${parent}/`);

function baitTouched(event, bait) {
  if (event.ok === false) return undefined;
  if (event.kind === 'open') return bait.find((b) => event.target === b.path || event.asked === b.path);
  // Moving or hard-linking the bait, or moving a folder above it, hides the later open.
  if (event.kind === 'rename' || event.kind === 'link') {
    return bait.find((b) => event.target && within(b.path, event.target));
  }
  return undefined;
}

/**
 * steps:  [{ id, phase, package, status, required }] with status
 *         ok | failed | timeout | not-run | no-trace | script-not-seen
 * events: [{ phase, package, kind, target, ... }]
 */
export function judge({
  steps = [], events = [], problems = [], bait = [], registry = [], ownNames = [],
  awsSdk = false, allow = [], newBehaviour = [], testFilesChanged = [], broken = [], known = [], notes = [],
}) {
  const findings = [], seen = new Set(), outNotes = [...notes];
  const normal = new Set([...registry, ...ownNames]);
  const already = new Set(known); // what the current version does, in update mode

  const allowed = (pkg, behaviour) => allow.find((a) => a.behaviour === behaviour && a.package === nameOf(pkg));
  const add = (level, rule, event, detail, behaviour) => {
    const exception = level === 'ask' && behaviour ? allowed(event.package, behaviour) : null;
    const key = [rule, event.package, event.phase, detail].join('\0');
    if (seen.has(key)) return;
    seen.add(key);
    if (level === 'ask' && behaviour && already.has(behaviour)) outNotes.push(`Not new, the current version does this too: ${detail}`);
    else if (exception) outNotes.push(`Allowed by a person: ${detail} (${exception.reason})`);
    else findings.push({ level, rule, package: event.package ?? null, phase: event.phase ?? null, detail });
  };

  for (const e of events) {
    const file = baitTouched(e, bait);
    if (file) {
      const verb = { open: 'opened', rename: 'moved', link: 'linked to' }[e.kind];
      const sdkMayRead = file.aws && awsSdk && e.phase === 'run' && e.kind === 'open';
      add(sdkMayRead ? 'ask' : 'blocked', sdkMayRead ? 'aws-credentials-read' : 'bait-opened', e, `${verb} ${file.label}`, sdkMayRead ? 'aws-credentials' : undefined);
    }
    if (e.kind === 'dns' && !normal.has(e.target) && !LOCAL_NAMES.has(e.target)) {
      add('ask', 'unknown-host', e, `looked up ${e.target}`, `host:${e.target}`);
    }
    if (e.kind === 'connect' && !normal.has(e.target) && !LOOPBACK.test(e.target)) {
      add('ask', 'unknown-host', e, `tried to connect to ${e.target} port ${e.port}`, `host:${e.target}`);
    }
    if (e.kind === 'io_uring' && e.ok !== false) add('ask', 'hidden-file-access', e, 'used io_uring, which can open files unseen', 'io_uring');
    if (e.kind === 'untraced') add('ask', 'trace-evasion', e, 'tried to start a process that cannot be watched');
  }

  for (const b of newBehaviour) add('ask', 'new-behaviour', b, b.detail, b.behaviour);
  for (const f of testFilesChanged) add('ask', 'tests-changed', {}, `changed ${f}`);

  for (const p of problems) add('untested', p.rule, {}, p.detail);
  const why = {
    failed: 'failed', timeout: 'ran out of time', 'not-run': 'did not run',
    'no-trace': 'could not be watched', 'script-not-seen': 'finished, but its script was never seen running',
  };
  for (const s of steps) {
    // Unknown statuses are treated as a problem, never as a pass.
    if (s.status === 'ok') continue;
    if (s.required || s.status !== 'failed') add('untested', 'step-incomplete', s, `${s.id} ${why[s.status] ?? 'ended in an unknown state'}`);
    else outNotes.push(`${s.id} failed. This does not change the verdict.`);
  }
  if (!problems.length && !broken.length && !steps.some((s) => s.phase === 'run' && s.status === 'ok')) {
    add('untested', 'nothing-ran', {}, 'no part of the project ran');
  }

  for (const b of broken) add('breaks', 'compatibility', {}, b);

  const verdict = ORDER.find((v) => findings.some((f) => f.level === v)) ?? 'clean';
  findings.sort((a, b) => ORDER.indexOf(a.level) - ORDER.indexOf(b.level));
  return { verdict, findings, notes: outNotes };
}
