// Entry point: pick the mode, run the stages, always leave a report.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { hostname } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { compareBehaviour, compareSteps, testChanges } from './compare.mjs';
import { judge } from './judge.mjs';
import { checkLock, projectSteps } from './plan.mjs';
import { buildReport, renderLog } from './report.mjs';
import * as vm from './stages.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const REGISTRY = 'registry.npmjs.org';

const registryAddresses = async () => {
  try { return (await lookup(REGISTRY, { all: true })).map((a) => a.address); } catch { return []; }
};

const readJson = (path) => { try { return JSON.parse(vm.readPlain(path)); } catch { return null; } };

/** Run one project in the VM and collect what happened. Does not judge it. */
async function runProject({ target, label, deadline, startSeconds, typecheck = false }) {
  const input = { steps: [], events: [], problems: [], notes: [], bait: [], registry: [REGISTRY], ownNames: [hostname().toLowerCase()] };
  const untrustedOutput = [];
  let lockHash = null;
  try {
    const lock = vm.readPlain(join(target, 'package-lock.json'));
    if (lock) lockHash = `sha256:${createHash('sha256').update(lock).digest('hex')}`;
    const pkg = readJson(join(target, 'package.json'));
    if (!pkg || typeof pkg !== 'object') input.problems.push({ rule: 'package-json', detail: 'package.json is missing or not valid' });
    input.problems.push(...checkLock(lock?.toString('utf8') ?? null, (p) => vm.readPlain(join(target, p)) !== null));
    if (input.problems.length) return { input, lockHash, untrustedOutput };

    const left = () => Math.floor((deadline - Date.now()) / 1000);
    const box = vm.setup(target, label);
    input.registry.push(...await registryAddresses());
    const got = vm.download(box, Math.max(1, Math.min(180, left())));
    if (!got.ok) {
      input.problems.push({ rule: 'download', detail: 'npm could not download the packages' });
      untrustedOutput.push({ step: 'download', text: got.output });
      return { input, lockHash, untrustedOutput };
    }
    const installs = vm.findInstallSteps(box.dir);
    input.awsSdk = installs.awsSdk;
    const project = projectSteps(pkg, {
      hasServerJs: vm.readPlain(join(target, 'server.js')) !== null,
      hasGyp: vm.readPlain(join(target, 'binding.gyp')) !== null,
      importable: vm.importable(box.dir, pkg),
      typecheck, hasTsc: vm.hasTsc(box.dir),
    });
    input.problems.push(...project.problems);
    input.bait = vm.plantBait(box);
    for (const step of [...installs.steps, ...project.steps]) {
      const full = step.id === 'start' && startSeconds ? startSeconds : step.seconds;
      const limit = Math.min(full, left());
      if (limit < 5) { input.steps.push({ ...step, status: 'not-run' }); continue; }
      const r = await vm.runStep(box, step, limit);
      // Cut short by the engine's own deadline, so it did not get its full time.
      if (r.step.status === 'ok' && step.longRunning && limit < full && left() <= 0) r.step.status = 'timeout';
      input.steps.push(r.step);
      input.events.push(...r.events);
      if (r.leftRunning) input.notes.push(`${step.id} left programs running in the background`);
      if (r.output) untrustedOutput.push({ step: step.id, text: r.output });
    }
    input.registry.push(...await registryAddresses());
  } catch (error) {
    input.problems.push({ rule: 'engine-error', detail: `Taster itself failed: ${error.message}` });
  }
  return { input, lockHash, untrustedOutput };
}

const allowList = () => JSON.parse(readFileSync(join(HERE, 'allow.json'), 'utf8')).exceptions;
const hostsIn = (...inputs) => inputs.flatMap((i) => i.events.filter((e) => e.kind === 'dns' || e.kind === 'connect').map((e) => e.target));

/** Test one project on its own. */
export async function testProject({ target, mode = 'clone', deadline = Date.now() + 8 * 60_000, startSeconds, notes = [] }) {
  const { input, lockHash, untrustedOutput } = await runProject({ target, label: 'run', deadline, startSeconds });
  const compatibility = Object.fromEntries(input.steps.filter((s) => s.compat).map((s) => [s.compat, s.status === 'ok' ? 'pass' : 'fail']));
  input.notes.push(...notes);
  return buildReport({ mode, lockHash, result: judge({ ...input, allow: allowList() }), compatibility, untrustedOutput, hosts: hostsIn(input) });
}

/** Test an update: the current version twice, then the new one, and compare. */
export async function testUpdate({ base, next, deadline = Date.now() + 15 * 60_000, startSeconds }) {
  const options = { deadline, startSeconds, typecheck: true };
  const old = [await runProject({ ...options, target: base, label: 'base-1' }), await runProject({ ...options, target: base, label: 'base-2' })];
  const now = await runProject({ ...options, target: next, label: 'new' });

  const events = old.map((r) => r.input.events);
  const behaviour = compareBehaviour(events, now.input.events);
  const steps = compareSteps(old.map((r) => r.input.steps), now.input.steps);
  const problems = [...now.input.problems];
  if (old.some((r) => r.input.problems.length)) {
    problems.push({ rule: 'current-version', detail: `the current version could not be tested, so there is nothing to compare with: ${old.flatMap((r) => r.input.problems)[0].detail}` });
  }
  const result = judge({
    ...now.input, problems, steps: steps.steps, broken: steps.broken,
    registry: [...new Set([...old, now].flatMap((r) => r.input.registry))],
    known: behaviour.known,
    // Without a full comparison every ordinary program would look new.
    newBehaviour: problems.length ? [] : behaviour.fresh.filter((b) => !now.input.bait.some((f) => b.behaviour === `file:${f.label}`)),
    testFilesChanged: testChanges(vm.changedFiles(base, next), readJson(join(base, 'package.json')), readJson(join(next, 'package.json'))),
    notes: [...now.input.notes, ...steps.notes], allow: allowList(),
  });
  return buildReport({ mode: 'update', lockHash: now.lockHash, result, compatibility: steps.compatibility, untrustedOutput: now.untrustedOutput, hosts: hostsIn(...old.map((r) => r.input), now.input) });
}

function finish(report, repo) {
  mkdirSync(join(repo, 'out-taster'), { recursive: true });
  writeFileSync(join(repo, 'out-taster', 'report.json'), `${JSON.stringify(report, null, 2)}\n`);
  console.log(renderLog(report));
  process.exitCode = report.verdict === 'clean' ? 0 : 1;
}

/** Leave time to write the report before Chainguard stops the check. */
export function engineDeadline(value, now = Date.now()) {
  const end = Date.parse(value ?? '');
  return Number.isNaN(end) ? now + 8 * 60_000 : end - 60_000;
}

async function main() {
  const repo = process.cwd();
  const base = process.env.CHAINGUARD_BASE_REVISION ?? '';
  if (existsSync(join(repo, 'target')) && existsSync(join(repo, 'job.json'))) {
    // Stops the target from reading the repo to learn that it is being tested.
    for (const dir of [repo, HERE]) chmodSync(dir, 0o700);
    finish(await testProject({ target: join(repo, 'target'), deadline: engineDeadline(process.env.CG_DEADLINE) }), repo);
    return;
  }
  const git = (...args) => spawnSync('git', args, { cwd: repo, encoding: 'utf8' });
  const diff = /^[0-9a-f]{40,64}$/.test(base) ? git('diff', '--quiet', base, 'HEAD', '--', 'package-lock.json').status : null;
  if (diff === 0) {
    console.log('::sandbox-summary::\nTaster: package-lock.json did not change, so there was nothing to test.\n::end-sandbox-summary::');
    return;
  }
  if (diff !== 1) {
    finish(buildReport({ mode: 'update', result: judge({ problems: [{ rule: 'mode', detail: 'could not compare with the base commit' }] }) }), repo);
    return;
  }
  // Clean copies of both commits, outside the repo.
  const copies = { base: '/root/taster-src/base', next: '/root/taster-src/next' };
  for (const [dir, commit] of [[copies.base, base], [copies.next, 'HEAD']]) {
    if (git('worktree', 'add', '--force', '--detach', dir, commit).status !== 0) throw new Error('git could not check out a commit');
    rmSync(join(dir, '.git'), { force: true });
  }
  chmodSync(repo, 0o700);
  const deadline = engineDeadline(process.env.CG_DEADLINE);
  finish(existsSync(join(copies.base, 'package-lock.json'))
    ? await testUpdate({ ...copies, deadline })
    : await testProject({ target: copies.next, mode: 'update', deadline, notes: ['There was no package-lock.json before, so there is no earlier version to compare with'] }), repo);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
