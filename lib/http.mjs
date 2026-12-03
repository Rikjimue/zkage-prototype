// Tiny shared helpers for the Node services (no framework, no dependencies).
import {readFile, writeFile, mkdir, rename} from 'node:fs/promises';
import {existsSync} from 'node:fs';
import path from 'node:path';

export function json(res, status, body, headers = {}) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...headers
  });
  res.end(data);
}

export async function readJson(req, limit = 64 * 1024) {
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if(size > limit) throw Object.assign(new Error('Body too large'), {status: 413});
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
  } catch {
    throw Object.assign(new Error('Invalid JSON'), {status: 400});
  }
}

// Allows only the listed browser origins. Returns true if the request was a
// preflight that has been answered.
export function cors(req, res, allowed) {
  const origin = req.headers.origin;
  if(origin && allowed.includes(origin)) {
    res.setHeader('access-control-allow-origin', origin);
    res.setHeader('vary', 'Origin');
    res.setHeader('access-control-allow-headers', 'content-type');
    res.setHeader('access-control-allow-methods', 'GET, POST, OPTIONS');
  }
  if(req.method === 'OPTIONS') {
    res.writeHead(204);
    res.end();
    return true;
  }
  return false;
}

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml', '.json': 'application/json', '.ico': 'image/x-icon',
  '.wasm': 'application/wasm', '.woff2': 'font/woff2'
};

export async function serveStatic(root, req, res, extraHeaders = {}) {
  const url = new URL(req.url, 'http://x');
  let rel = decodeURIComponent(url.pathname);
  if(rel.endsWith('/')) rel += 'index.html';
  const file = path.normalize(path.join(root, rel));
  if(!file.startsWith(path.normalize(root) + path.sep)) {
    res.writeHead(403); res.end(); return;
  }
  try {
    const body = await readFile(file);
    const headers = {
      'content-type': TYPES[path.extname(file)] ?? 'application/octet-stream',
      'cache-control': 'no-cache',
      'accept-ranges': 'bytes',
      ...extraHeaders
    };
    // Single byte ranges only (the ZK prover fetches a prefix of the CRS).
    const m = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range ?? '');
    if(m) {
      const start = Number(m[1]);
      const end = Math.min(m[2] ? Number(m[2]) : body.length - 1, body.length - 1);
      if(start > end) {
        res.writeHead(416, {'content-range': `bytes */${body.length}`}); res.end(); return;
      }
      res.writeHead(206, {...headers, 'content-range': `bytes ${start}-${end}/${body.length}`});
      res.end(body.subarray(start, end + 1));
      return;
    }
    res.writeHead(200, headers);
    res.end(body);
  } catch {
    res.writeHead(404, {'content-type': 'text/plain', 'cache-control': 'no-store'}); res.end('Not found');
  }
}

// A JSON file used as a tiny database. Good enough for a single-process demo.
export async function jsonStore(file, initial) {
  await mkdir(path.dirname(file), {recursive: true});
  let data = initial;
  if(existsSync(file)) data = JSON.parse(await readFile(file, 'utf8'));
  let pending = Promise.resolve();
  return {
    data,
    save() {
      pending = pending.then(async () => {
        const tmp = file + '.tmp';
        await writeFile(tmp, JSON.stringify(data, null, 2));
        await rename(tmp, file);
      });
      return pending;
    }
  };
}

export function route(handlers) {
  return async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const key = `${req.method} ${url.pathname}`;
    const handler = handlers[key] ?? handlers['*'];
    try {
      if(!handler) return json(res, 404, {error: 'not_found'});
      await handler(req, res, url);
    } catch (e) {
      const status = e.status ?? 500;
      if(status === 500) console.error(e);
      if(!res.headersSent) json(res, status, {error: status === 500 ? 'server_error' : e.message});
    }
  };
}

export const env = (name, fallback) => process.env[name] ?? fallback;
