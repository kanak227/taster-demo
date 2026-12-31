// Decides what to check and run, from the project's own files. Pure.
import { posix } from 'node:path';

const REGISTRY = 'https://registry.npmjs.org/';

/** Refuse anything npm would fetch from somewhere other than the registry or the project itself. */
export function checkLock(lockText, hasFile = () => false) {
  const bad = (detail) => [{ rule: 'lockfile', detail }];
  if (lockText === null) return bad('package-lock.json is missing or is not an ordinary file');
  let lock;
  try { lock = JSON.parse(lockText); } catch { return bad('package-lock.json is not valid JSON'); }
  if (!(lock?.lockfileVersion >= 2) || typeof lock.packages !== 'object' || !lock.packages) {
    return bad('package-lock.json is too old. Version 2 or 3 is needed');
  }
  const problems = [];
  for (const [path, entry] of Object.entries(lock.packages)) {
    if (path === '' || entry?.inBundle) continue;
    const from = entry?.resolved;
    const local = typeof from === 'string' && from.startsWith('file:') ? posix.normalize(from.slice(5)) : null;
    let why = null;
    if (!path.startsWith('node_modules/') || entry?.link) why = 'is a workspace or linked folder, which is not supported yet';
    else if (typeof from !== 'string') why = 'does not say where it comes from';
    else if (!entry.integrity) why = 'has no integrity hash';
    else if (local !== null) {
      if (local.startsWith('..') || local.startsWith('/') || /^[a-z]:/i.test(local) || !hasFile(local)) why = 'points to a file outside the project';
    } else if (!from.startsWith(REGISTRY)) why = 'does not come from the npm registry';
    if (why) problems.push({ rule: 'package-source', detail: `${path.replace(/^node_modules\//, '')} ${why}` });
  }
  return problems.slice(0, 20);
}

const text = (v) => (typeof v === 'string' && v.trim() ? v : null);

/** The install scripts npm will run for one installed package. */
export function installScripts(pkg, hasGyp) {
  const s = pkg.scripts ?? {};
  const list = ['preinstall', 'install', 'postinstall'].map((k) => text(s[k])).filter(Boolean);
  if (hasGyp && !text(s.install) && !text(s.preinstall) && pkg.gypfile !== false) list.push('node-gyp rebuild');
  return list;
}

/** The project's own scripts, in the order npm runs them. */
export function projectSteps(pkg, { hasServerJs = false, hasGyp = false, importable = [], typecheck = false, hasTsc = false } = {}) {
  const s = pkg.scripts ?? {};
  const steps = [], problems = [];
  const script = (id, name, phase, extra = {}) => steps.push({
    id, phase, package: null, required: true, seconds: 180, command: ['npm', 'run', name], expect: [text(s[name])].filter(Boolean), ...extra,
  });
  // "npm run install" also runs preinstall and postinstall, so they are not run twice.
  if (text(s.install)) {
    script('project install', 'install', 'install', { expect: ['preinstall', 'install', 'postinstall'].map((k) => text(s[k])).filter(Boolean) });
  } else {
    for (const k of ['preinstall', 'postinstall']) if (text(s[k])) script(`project ${k}`, k, 'install');
    if (hasGyp && !text(s.preinstall)) problems.push({ rule: 'project-native-build', detail: 'the project has its own native build, which is not supported yet' });
  }
  for (const k of ['prepublish', 'prepare']) if (text(s[k])) script(`project ${k}`, k, 'install');

  if (text(s.build)) script('build', 'build', 'run', { compat: 'build' });
  if (typecheck && text(s.typecheck)) script('typecheck', 'typecheck', 'run', { compat: 'typecheck', required: false });
  else if (typecheck && hasTsc) {
    steps.push({ id: 'typecheck', phase: 'run', package: null, required: false, seconds: 180, expect: [], compat: 'typecheck', command: ['node_modules/.bin/tsc', '--noEmit'] });
  }
  // A failing test still ran and was watched. npm's placeholder is not a test.
  if (text(s.test) && !/no test specified/.test(s.test)) script('test', 'test', 'run', { compat: 'test', required: false });

  if (text(s.start) || hasServerJs) {
    steps.push({ id: 'start', phase: 'run', package: null, required: true, seconds: 30, longRunning: true, command: ['npm', 'start'], expect: [text(s.start)].filter(Boolean) });
  } else {
    for (const name of importable) {
      steps.push({ id: `import ${name}`, phase: 'run', package: name, required: true, seconds: 20, longRunning: true, expect: [],
        command: ['node', '--input-type=module', '-e', 'await import(process.argv[1])', '--', name] });
    }
  }
  return { steps, problems };
}

/** True if every expected script text was seen being handed to a shell. */
export function scriptsSeen(expect, events) {
  // strace shortens long strings, so compare the start.
  const ran = events.filter((e) => e.kind === 'exec' && e.ok && e.argv[1] === '-c').map((e) => e.argv[2] ?? '');
  return expect.every((want) => ran.some((got) => got.startsWith(want.trim().slice(0, 500))));
}

/** Decide a step's status from what was observed. Anything unproven is not "ok". */
export function stepStatus({ longRunning, expect, code, stopped, trace }) {
  if (!trace || trace.unparsed > 0 || trace.exits === 0 || !trace.events.some((e) => e.kind === 'exec' && e.ok)) return 'no-trace';
  if (stopped && !longRunning) return 'timeout';
  if (!stopped && code !== 0) return 'failed';
  return scriptsSeen(expect, trace.events) ? 'ok' : 'script-not-seen';
}
