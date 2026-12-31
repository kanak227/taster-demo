// Compares the current version of a project with the updated one. Pure.

const HOME = '/home/dev';
const PROJECT = `${HOME}/project`;
// Files every program reads: libraries, certificates and name lookup settings.
const SYSTEM = /^\/(usr|lib|lib64|bin|sbin|dev|sys)(\/|$)|^\/etc\/(ld\.so|ssl\/|resolv\.conf|hosts$|nsswitch\.conf|localtime|gai\.conf|host\.conf)/;

const inside = (path, dir) => path === dir || path.startsWith(`${dir}/`);
/** Replace parts that change on every run. */
const steady = (path) => path.replace(/\d{4,}|[0-9a-f]{8,}/gi, '*');

function fileKey({ target, ok }) {
  if (!target?.startsWith('/') || SYSTEM.test(target) || inside(target, PROJECT) || inside(target, `${HOME}/.npm`)) return null;
  if (/^\/(var\/)?tmp(\/|$)/.test(target)) return 'temporary files';
  if (target.startsWith('/proc/')) return /\/(environ|mem|maps)$/.test(target) ? target.replace(/\/\d+\//g, '/*/') : null;
  if (ok === false) {
    // Looking for a private file that is not there still matters. Node's own module search does not.
    if (!inside(target, HOME) || /(^|\/)(package\.json|node_modules)(\/|$)/.test(target)) return null;
  }
  return steady(inside(target, HOME) ? `~${target.slice(HOME.length)}` : target);
}

const programKey = ({ target, ok }) => (!target || ok === false ? null
  : steady(inside(target, PROJECT) ? target.slice(PROJECT.length + 1) : target));

/** Reduce events to a map of behaviour to a short description. */
export function behaviours(events) {
  const found = new Map();
  const add = (key, detail, e) => { if (!found.has(key)) found.set(key, { behaviour: key, detail, package: e.package ?? null, phase: e.phase ?? null }); };
  for (const e of events) {
    if (e.kind === 'dns' || e.kind === 'connect') add(`host:${e.target}`, `contacted ${e.target}`, e);
    if (e.kind === 'open') {
      const file = fileKey(e);
      if (file) add(`file:${file}`, `${e.ok === false ? 'looked for' : 'opened'} ${file}`, e);
      if (e.ok !== false && inside(e.target ?? '', `${HOME}/.aws`)) add('aws-credentials', 'read ~/.aws/credentials', e);
    }
    if (e.kind === 'exec') { const p = programKey(e); if (p) add(`exec:${p}`, `started ${p}`, e); }
  }
  return found;
}

/** What the update did that no run of the current version did. */
export function compareBehaviour(baseRuns, next) {
  const known = new Set(baseRuns.flatMap((events) => [...behaviours(events).keys()]));
  // Hosts and bait have their own rules in the judge.
  const fresh = [...behaviours(next).values()].filter((b) => !known.has(b.behaviour) && /^(file|exec):/.test(b.behaviour));
  return { known: [...known], fresh };
}

const PROVEN_BAD = new Set(['failed', 'timeout']);

/**
 * Compare step results. A step that worked before and fails now is broken.
 * A step that already failed is ignored, and that is said out loud.
 */
export function compareSteps(baseRuns, next) {
  const broken = [], notes = [], steps = [], compatibility = {};
  const before = (id) => baseRuns.map((run) => run.find((s) => s.id === id)?.status ?? null);
  for (const step of next) {
    const old = before(step.id);
    const worked = old.length > 0 && old.every((s) => s === 'ok');
    let outcome = step.status === 'ok' ? 'pass' : 'fail';
    if (step.status === 'failed' && worked) {
      broken.push(`${step.id} worked before the update and fails now`);
    } else if (PROVEN_BAD.has(step.status) && old.length && old.every((s) => PROVEN_BAD.has(s))) {
      notes.push(`${step.id} already failed before the update, so it was ignored`);
      outcome = 'already-failing';
    } else if (step.status === 'failed' && old.includes('ok')) {
      notes.push(`${step.id} gives different results on the current version, so it was ignored`);
      outcome = 'unstable';
    } else steps.push(step);
    if (step.compat) compatibility[step.compat] = outcome;
  }
  if (!next.some((s) => s.compat)) notes.push('Could not confirm that the code still works: the project has no build, type check or test');
  return { steps, broken, notes, compatibility };
}

const TEST_FILE = /(^|\/)(tests?|__tests__|__snapshots__|specs?|e2e|cypress)\/|\.(test|spec)\.[^/]+$|(^|\/)(test|spec)\.[cm]?[jt]sx?$|(^|\/)(jest|vitest|playwright|cypress|karma|ava)\.config\.[^/]+$|(^|\/)\.(mocharc|taprc|c8rc|nycrc)[^/]*$/i;
const TEST_SCRIPTS = ['pretest', 'test', 'posttest', 'pretypecheck', 'typecheck', 'posttypecheck'];

/** Test files, test settings and test scripts that changed along with the package. */
export function testChanges(changedPaths, basePkg, nextPkg) {
  const list = changedPaths.filter((p) => TEST_FILE.test(p));
  for (const name of TEST_SCRIPTS) {
    if ((basePkg?.scripts?.[name] ?? null) !== (nextPkg?.scripts?.[name] ?? null)) list.push(`the "${name}" script`);
  }
  if (JSON.stringify(basePkg?.jest ?? null) !== JSON.stringify(nextPkg?.jest ?? null)) list.push('the "jest" settings');
  return list;
}
