// Everything that touches the VM: users, files and processes. Linux and root only.
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync, closeSync, constants, cpSync, createReadStream, existsSync, fstatSync, lstatSync, mkdirSync, openSync,
  readdirSync, readFileSync, readlinkSync, readSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { createParser, straceArgs } from './trace.mjs';
import { installScripts, stepStatus } from './plan.mjs';

export const USER = 'dev'; // an ordinary name, so the VM gives less away
const HOME = `/home/${USER}`;
const LOGS = '/root/taster-logs';
const MAX_TRACE = 500 * 1024 * 1024;

const must = (cmd, args) => {
  const r = spawnSync(cmd, args, { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`${cmd} failed during setup`);
  return r.stdout.trim();
};

/** Read a target's file without following links or waiting on pipes. */
export function readPlain(path, max = 50 * 1024 * 1024) {
  let fd;
  try {
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const s = fstatSync(fd);
    return s.isFile() && s.size <= max ? readFileSync(fd) : null;
  } catch { return null; } finally { if (fd !== undefined) closeSync(fd); }
}

const isPlainFile = (path) => { try { return lstatSync(path).isFile(); } catch { return false; } };
const parse = (buffer) => { try { const v = JSON.parse(buffer); return v && typeof v === 'object' ? v : null; } catch { return null; } };

function cleanEnv() {
  const env = { PATH: process.env.PATH, HOME, USER, LOGNAME: USER, SHELL: '/bin/sh', TERM: 'xterm-256color' };
  // The VM presents its own HTTPS certificate, so these two must stay.
  for (const k of ['NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE']) if (process.env[k]) env[k] = process.env[k];
  return env;
}

/** Remove everything an earlier run left behind, so runs cannot affect each other. */
function reset(uid, gid) {
  killUser(uid);
  rmSync(HOME, { recursive: true, force: true });
  mkdirSync(HOME, { mode: 0o700 });
  must('chown', [`${uid}:${gid}`, HOME]);
  for (const dir of ['/tmp', '/var/tmp', '/dev/shm']) {
    if (!existsSync(dir)) continue;
    for (const name of readdirSync(dir)) {
      const at = join(dir, name);
      if (lstatSync(at).uid === uid) rmSync(at, { recursive: true, force: true });
    }
  }
}

export function setup(targetDir, label = 'run') {
  if (process.getuid?.() !== 0) throw new Error('Taster must run as root inside the VM');
  if (spawnSync('id', [USER]).status !== 0) must('adduser', ['-D', USER]);
  const uid = Number(must('id', ['-u', USER])), gid = Number(must('id', ['-g', USER]));
  const logs = join(LOGS, label);
  rmSync(logs, { recursive: true, force: true });
  mkdirSync(logs, { recursive: true, mode: 0o700 });
  chmodSync(LOGS, 0o700);
  reset(uid, gid);

  const dir = join(HOME, 'project');
  cpSync(targetDir, dir, { recursive: true, verbatimSymlinks: true });
  rmSync(join(dir, '.npmrc'), { recursive: true, force: true });
  rmSync(join(dir, 'node_modules'), { recursive: true, force: true });
  must('chown', ['-hR', `${uid}:${gid}`, dir]);
  return { uid, gid, dir, logs, count: 0 };
}

/** Create fresh fake credentials. Random, so secret scanners find nothing in the repo. */
export function plantBait({ uid, gid }) {
  const hex = (n) => randomBytes(n).toString('hex');
  const files = [
    ['.aws/credentials', `[default]\naws_access_key_id = AKIA${hex(8).toUpperCase()}\naws_secret_access_key = ${randomBytes(30).toString('base64')}\n`, true],
    ['.ssh/id_ed25519', `-----BEGIN OPENSSH PRIVATE KEY-----\n${randomBytes(192).toString('base64')}\n-----END OPENSSH PRIVATE KEY-----\n`],
    ['.config/gh/hosts.yml', `github.com:\n    user: ${USER}\n    oauth_token: gho_${hex(18)}\n    git_protocol: https\n`],
  ];
  for (const [name, body] of files) {
    mkdirSync(join(HOME, name, '..'), { recursive: true, mode: 0o700 });
    writeFileSync(join(HOME, name), body, { mode: 0o600 });
  }
  must('chown', ['-R', `${uid}:${gid}`, join(HOME, '.aws'), join(HOME, '.ssh'), join(HOME, '.config')]);
  return files.map(([name, , aws]) => ({ path: join(HOME, name), label: `~/${name}`, aws: !!aws }));
}

/** Download only. Nothing from the target runs here. */
export function download({ uid, gid, dir, logs }, seconds) {
  const outFile = join(logs, 'download.out');
  const log = openSync(outFile, 'w', 0o600);
  const r = spawnSync('npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund'], {
    cwd: dir, uid, gid, env: cleanEnv(), stdio: ['ignore', log, log], timeout: seconds * 1000, killSignal: 'SIGKILL',
  });
  closeSync(log);
  killUser(uid);
  // npm trusts this file about which packages have scripts, and the target influences it.
  rmSync(join(dir, 'node_modules', '.package-lock.json'), { force: true });
  return { ok: r.status === 0, output: r.status === 0 ? null : tail(outFile) };
}

/** Find every installed package that has install scripts, by reading the files on disk. */
export function findInstallSteps(dir) {
  const steps = new Map(), problems = [];
  let awsSdk = false;
  const walk = (modules, depth) => {
    if (depth > 60 || !existsSync(modules)) return;
    for (const entry of readdirSync(modules, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === '.bin') continue;
      const names = entry.name.startsWith('@')
        ? readdirSync(join(modules, entry.name), { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => `${entry.name}/${e.name}`)
        : [entry.name];
      for (const name of names) {
        if (name === 'aws-sdk' || name.startsWith('@aws-sdk/')) awsSdk = true;
        const at = join(modules, name);
        const pkg = parse(readPlain(join(at, 'package.json')));
        const expect = pkg ? installScripts(pkg, isPlainFile(join(at, 'binding.gyp'))) : [];
        if (expect.length) {
          const version = /^\d+\.\d+\.\d+[\w.+-]*$/.test(pkg.version ?? '') ? pkg.version : null;
          const id = version ? `${name}@${version}` : name;
          const old = steps.get(id);
          steps.set(id, { id: `install ${id}`, phase: 'install', package: id, required: true, seconds: 180,
            expect: [...new Set([...(old?.expect ?? []), ...expect])],
            command: ['npm', 'rebuild', '--dangerously-allow-all-scripts', '--foreground-scripts', '--', id] });
        }
        walk(join(at, 'node_modules'), depth + 1);
      }
    }
  };
  walk(join(dir, 'node_modules'), 0);
  return { steps: [...steps.values()], problems, awsSdk };
}

/** Direct dependencies that have something to import. Type-only packages do not. */
export function importable(dir, pkg) {
  return Object.keys({ ...pkg.dependencies, ...pkg.optionalDependencies }).filter((name) => {
    const at = join(dir, 'node_modules', name);
    const dep = parse(readPlain(join(at, 'package.json')));
    return dep && (dep.main || dep.exports || dep.module || isPlainFile(join(at, 'index.js')));
  });
}

export const hasTsc = (dir) => isPlainFile(join(dir, 'tsconfig.json')) && existsSync(join(dir, 'node_modules', '.bin', 'tsc'));

/** Paths that differ between two project folders. */
export function changedFiles(a, b) {
  const list = (root) => {
    const found = new Map();
    const walk = (rel) => {
      for (const e of readdirSync(join(root, rel), { withFileTypes: true })) {
        if (e.name === '.git' || e.name === 'node_modules') continue;
        const path = rel ? `${rel}/${e.name}` : e.name;
        if (e.isDirectory()) walk(path);
        else found.set(path, e.isSymbolicLink() ? Buffer.from(`link:${readlinkSync(join(root, path))}`) : readPlain(join(root, path)));
      }
    };
    walk('');
    return found;
  };
  const old = list(a), now = list(b);
  return [...new Set([...old.keys(), ...now.keys()])].filter((p) => {
    const x = old.get(p), y = now.get(p);
    return !x || !y || !x.equals(y); // a file that could not be read counts as changed
  });
}

function processes() {
  const list = [];
  for (const pid of readdirSync('/proc')) {
    if (!/^\d+$/.test(pid)) continue;
    try {
      const s = readFileSync(`/proc/${pid}/status`, 'utf8');
      const field = (k) => new RegExp(`^${k}:\\s+(\\S+)`, 'm').exec(s)?.[1];
      if (field('State') !== 'Z') list.push({ pid: Number(pid), parent: Number(field('PPid')), uid: Number(field('Uid')) });
    } catch { /* it ended while we looked */ }
  }
  return list;
}

function killUser(uid) {
  for (let i = 0; i < 50; i++) {
    const mine = processes().filter((p) => p.uid === uid);
    if (!mine.length) return;
    for (const p of mine) { try { process.kill(p.pid, 'SIGKILL'); } catch { /* already gone */ } }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
  }
  throw new Error('could not stop the target');
}

async function readTrace(file) {
  if (!existsSync(file) || statSync(file).size > MAX_TRACE) return null;
  const parser = createParser();
  for await (const line of createInterface({ input: createReadStream(file), crlfDelay: Infinity })) parser.add(line);
  return parser.end();
}

/** The last part of a file, without loading a huge one. */
function tail(file, bytes = 8000) {
  const fd = openSync(file, 'r');
  try {
    const { size } = fstatSync(fd), buffer = Buffer.alloc(Math.min(size, bytes));
    readSync(fd, buffer, 0, buffer.length, size - buffer.length);
    return buffer.toString('utf8');
  } finally { closeSync(fd); }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Run one command as the limited user under strace, and return what happened. */
export async function runStep(box, step, seconds) {
  const n = String(++box.count).padStart(3, '0');
  const traceFile = join(box.logs, `${n}.trace`), outFile = join(box.logs, `${n}.out`);
  const out = openSync(outFile, 'w', 0o600);
  const child = spawn('strace', straceArgs(USER, traceFile, step.command), { cwd: box.dir, env: cleanEnv(), stdio: ['ignore', out, out] });
  closeSync(out);
  let code = null, done = false;
  child.on('error', () => { done = true; });
  child.on('close', (c) => { code = c; done = true; });

  // strace waits for every process it follows. A script that leaves something
  // running in the background must not hold up the step, so watch the main one.
  const end = Date.now() + seconds * 1000;
  let main = null, mainGone = null, stopped = false, leftRunning = false;
  while (!done) {
    await sleep(100);
    if (done) break;
    const now = processes();
    main ??= now.find((p) => p.parent === child.pid)?.pid ?? null;
    if (main && !now.some((p) => p.pid === main)) mainGone ??= Date.now();
    if (mainGone && Date.now() - mainGone > 3000) { leftRunning = true; break; }
    if (Date.now() > end) { stopped = true; break; }
  }
  killUser(box.uid);
  for (let i = 0; i < 50 && !done; i++) await sleep(100);
  if (!done) { child.kill('SIGKILL'); await sleep(200); }

  const trace = await readTrace(traceFile);
  const status = stepStatus({ longRunning: step.longRunning, expect: step.expect, code, stopped, trace });
  return {
    step: { id: step.id, phase: step.phase, package: step.package, required: step.required, status, compat: step.compat },
    leftRunning,
    events: (trace?.events ?? []).map((e) => ({ ...e, phase: step.phase, package: step.package })),
    output: status === 'ok' ? null : tail(outFile),
  };
}
