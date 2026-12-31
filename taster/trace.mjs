// Builds the strace command and turns its log into events. No side effects.

const CALLS = [
  'open', 'openat', 'openat2', 'execve', 'execveat',
  'connect', 'sendto', 'sendmsg', 'sendmmsg',
  'rename', 'renameat', 'renameat2', 'link', 'linkat', 'symlink', 'symlinkat',
  'io_uring_setup', 'clone', 'clone3',
];

// "?" makes strace skip calls that do not exist on this CPU.
export function straceArgs(user, logFile, command) {
  return ['-f', '-y', '-s', '1024', '--seccomp-bpf', '-u', user,
    '-e', `trace=${CALLS.map((c) => `?${c}`).join(',')}`, '-o', logFile, ...command];
}

const ESCAPES = { n: 10, t: 9, r: 13, v: 11, f: 12, '"': 34, '\\': 92 };

/** Undo strace's string escaping. Returns a Buffer, because payloads are binary. */
export function unescapeBytes(text) {
  const out = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== '\\') { out.push(...Buffer.from(text[i])); continue; }
    const rest = text.slice(i + 1, i + 4);
    const octal = /^[0-7]{1,3}/.exec(rest);
    const hex = /^x([0-9a-f]{2})/i.exec(rest);
    if (octal) { out.push(parseInt(octal[0], 8) & 255); i += octal[0].length; }
    else if (hex) { out.push(parseInt(hex[1], 16)); i += 3; }
    else { out.push(ESCAPES[text[i + 1]] ?? 63); i += 1; }
  }
  return Buffer.from(out);
}

const unescape = (text) => unescapeBytes(text).toString('utf8');

/**
 * Split "name(a, b) = result" at the top level. Targets choose file names, so
 * this walks the text instead of trusting a pattern to find the right bracket.
 */
export function splitCall(text) {
  const open = text.indexOf('(');
  if (open < 1 || !/^[a-z0-9_]+$/.test(text.slice(0, open))) return null;
  const args = [];
  let depth = 0, start = open + 1, inString = false, inPath = false;
  for (let i = open + 1; i < text.length; i++) {
    const c = text[i];
    if (c === '\\') { i++; continue; }
    if (inString) { if (c === '"') inString = false; continue; }
    if (inPath) { if (c === '>') inPath = false; continue; }
    if (c === '"') inString = true;
    else if (c === '<' && text[i + 1] !== '<' && /(\d|AT_FDCWD)$/.test(text.slice(Math.max(0, i - 8), i))) inPath = true;
    else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' && depth === 0) {
      if (i > start) args.push(text.slice(start, i).trim());
      const tail = /^\s*= (.*)$/s.exec(text.slice(i + 1));
      return tail ? { name: text.slice(0, open), args, result: tail[1] } : null;
    } else if (c === ')' || c === ']' || c === '}') depth--;
    else if (c === ',' && depth === 0) { args.push(text.slice(start, i).trim()); start = i + 1; }
  }
  return null;
}

const quoted = (arg) => {
  const m = /^"((?:[^"\\]|\\.)*)"/s.exec(arg ?? '');
  return m ? unescape(m[1]) : null;
};
const quotedAll = (arg) => [...(arg ?? '').matchAll(/"((?:[^"\\]|\\.)*)"/gs)].map((m) => unescape(m[1]));
const fdPath = (arg) => {
  const m = /^(?:\d+|AT_FDCWD)<((?:[^>\\]|\\.)*)>/s.exec(arg ?? '');
  return m ? unescape(m[1]) : null;
};

/** Join a folder and a path, and resolve "." and "..". Always POSIX. */
export function resolvePath(dir, path) {
  if (path === null || path === undefined) return null;
  const full = path.startsWith('/') ? path : `${dir ?? '?'}/${path}`;
  const parts = [];
  for (const p of full.split('/')) {
    if (p === '..') parts.pop();
    else if (p && p !== '.') parts.push(p);
  }
  return (full.startsWith('/') ? '/' : '') + parts.join('/');
}

/** Read the first question of a DNS packet. Returns null if it is not a query. */
export function dnsName(packet) {
  if (packet.length < 17 || packet[2] & 0x80 || packet.readUInt16BE(4) !== 1) return null;
  const labels = [];
  let i = 12;
  while (i < packet.length && packet[i] !== 0) {
    const n = packet[i];
    if (n > 63 || i + 1 + n > packet.length) return null;
    labels.push(packet.toString('latin1', i + 1, i + 1 + n));
    i += n + 1;
  }
  return labels.length && i < packet.length ? labels.join('.').toLowerCase() : null;
}

function address(arg) {
  const v4 = /sin_port=htons\((\d+)\), sin_addr=inet_addr\("([\d.]+)"\)/.exec(arg);
  if (v4) return { port: Number(v4[1]), host: v4[2] };
  const v6 = /sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6, "([0-9a-f:.]+)"/i.exec(arg);
  return v6 ? { port: Number(v6[1]), host: v6[2].replace(/^::ffff:(?=\d+\.)/i, '') } : null;
}

function toEvents({ name, args, result }, dnsSockets) {
  // null means strace never saw the end of the call, usually because the process was killed.
  const ok = result.startsWith('?') ? null : !result.startsWith('-1');
  const returned = fdPath(result);
  switch (name) {
    case 'open':
      return [{ kind: 'open', target: returned ?? quoted(args[0]), asked: quoted(args[0]), ok }];
    case 'openat': case 'openat2': {
      const asked = resolvePath(fdPath(args[0]), quoted(args[1]));
      return [{ kind: 'open', target: returned ?? asked, asked, ok }];
    }
    case 'execve':
      return [{ kind: 'exec', target: quoted(args[0]), argv: quotedAll(args[1]), ok }];
    case 'execveat':
      return [{ kind: 'exec', target: resolvePath(fdPath(args[0]), quoted(args[1])), argv: quotedAll(args[2]), ok }];
    case 'rename':
      return [{ kind: 'rename', target: quoted(args[0]), to: quoted(args[1]), ok }];
    case 'renameat': case 'renameat2':
      return [{ kind: 'rename', target: resolvePath(fdPath(args[0]), quoted(args[1])), to: resolvePath(fdPath(args[2]), quoted(args[3])), ok }];
    case 'link':
      return [{ kind: 'link', target: quoted(args[0]), to: quoted(args[1]), ok }];
    case 'linkat': {
      const path = quoted(args[1]);
      const from = path === '' ? fdPath(args[0]) : resolvePath(fdPath(args[0]), path);
      return [{ kind: 'link', target: from, to: resolvePath(fdPath(args[2]), quoted(args[3])), ok }];
    }
    case 'symlink':
      return [{ kind: 'symlink', target: quoted(args[0]), to: quoted(args[1]), ok }];
    case 'symlinkat':
      return [{ kind: 'symlink', target: quoted(args[0]), to: resolvePath(fdPath(args[1]), quoted(args[2])), ok }];
    case 'connect': {
      const to = address(args[1]);
      const socket = fdPath(args[0]);
      if (to?.port === 53) dnsSockets.add(socket); else dnsSockets.delete(socket);
      // Port 0 is how the C library sorts addresses. It sends nothing.
      if (!to || to.port === 0 || to.port === 53) return [];
      return [{ kind: 'connect', target: to.host, port: to.port, ok }];
    }
    case 'sendto': case 'sendmsg': case 'sendmmsg': {
      const all = args.join(', ');
      const to = address(all);
      if (to ? to.port !== 53 : !dnsSockets.has(fdPath(args[0]))) {
        return to && to.port !== 0 ? [{ kind: 'connect', target: to.host, port: to.port, ok }] : [];
      }
      const payloads = name === 'sendto' ? [args[1]] : [...all.matchAll(/iov_base=("(?:[^"\\]|\\.)*")/gs)].map((m) => m[1]);
      return payloads.map((p) => dnsName(unescapeBytes((p ?? '').replace(/^"|"(\.\.\.)?$/g, ''))))
        .filter(Boolean).map((host) => ({ kind: 'dns', target: host, ok }));
    }
    case 'io_uring_setup':
      return [{ kind: 'io_uring', target: null, ok }];
    case 'clone': case 'clone3':
      return args.join().includes('CLONE_UNTRACED') ? [{ kind: 'untraced', target: null, ok }] : [];
    default:
      return [];
  }
}

const UNFINISHED = ' <unfinished ...>';

/** Feed lines in with add(), then call end(). */
export function createParser() {
  const events = [], pending = new Map(), dnsSockets = new Set(), seen = new Set();
  let unparsed = 0, exits = 0, lines = 0;

  const accept = (text) => {
    const call = splitCall(text);
    if (!call) { unparsed++; return; }
    for (const e of toEvents(call, dnsSockets)) {
      const key = JSON.stringify(e);
      if (!seen.has(key)) { seen.add(key); events.push(e); }
    }
  };

  return {
    add(line) {
      const m = /^(?:(\d+)\s+)?(.*)$/s.exec(line);
      const pid = m[1] ?? '', text = m[2];
      if (!text) return;
      lines++;
      if (text.startsWith('--- ')) return;
      if (text.startsWith('+++ ')) {
        exits++;
        // A thread that calls execve takes over its leader's process ID.
        const from = /superseded by execve in pid (\d+)/.exec(text)?.[1];
        if (from && pending.has(from)) { pending.set(pid, pending.get(from)); pending.delete(from); }
        return;
      }
      if (text.endsWith(UNFINISHED)) { pending.set(pid, text.slice(0, -UNFINISHED.length)); return; }
      const resumed = /^<\.\.\. [a-z0-9_]+ resumed>/.exec(text);
      if (resumed) {
        const begin = pending.get(pid);
        pending.delete(pid);
        if (begin === undefined) unparsed++;
        else accept(begin + text.slice(resumed[0].length));
        return;
      }
      accept(text);
    },
    end() {
      // A call cut off by a kill still counts as an attempt.
      for (const begin of pending.values()) {
        const text = begin.replace(/,?\s*$/, '');
        const call = splitCall(`${text}) = ?`);
        if (call) accept(`${text}) = ?`); else unparsed++;
      }
      return { events, unparsed, exits, lines };
    },
  };
}

export function parseTrace(text) {
  const parser = createParser();
  for (const line of text.split('\n')) parser.add(line);
  return parser.end();
}
