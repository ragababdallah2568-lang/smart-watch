'use strict';
/* Clock sync server: tiny dependency-light Node.js server.
   - Serves the PWA from ./public
   - Stores each sync profile (identified by a secret code) in a JSON file
   - Optional: Web Push so alarms ring even when the app is closed */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

let webpush = null;
try { webpush = require('web-push'); } catch (e) { console.warn('[push] web-push not installed: background alarms disabled'); }

const PORT = +process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PUBLIC_DIR = path.join(__dirname, 'public');
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const MAX_BODY = 256 * 1024;
const MAX_PROFILES = +process.env.MAX_PROFILES || 5000;
const STORE_FILE = path.join(DATA_DIR, 'store.json');
const VAPID_FILE = path.join(DATA_DIR, 'vapid.json');
fs.mkdirSync(DATA_DIR, { recursive: true });

/* ---------- storage ---------- */
let store = { profiles: {} };
try { const j = JSON.parse(fs.readFileSync(STORE_FILE, 'utf8')); if (j && j.profiles) store = j; } catch (e) {}
let saveTimer = null;
function save() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    const tmp = STORE_FILE + '.tmp';
    fs.writeFile(tmp, JSON.stringify(store), (err) => { if (!err) fs.rename(tmp, STORE_FILE, () => {}); });
  }, 300);
}
function flushSync() { try { fs.writeFileSync(STORE_FILE, JSON.stringify(store)); } catch (e) {} }
process.on('SIGTERM', () => { flushSync(); process.exit(0); });
process.on('SIGINT', () => { flushSync(); process.exit(0); });

/* ---------- VAPID (push) ---------- */
let vapid = null;
if (webpush) {
  try { vapid = JSON.parse(fs.readFileSync(VAPID_FILE, 'utf8')); }
  catch (e) { vapid = webpush.generateVAPIDKeys(); fs.writeFileSync(VAPID_FILE, JSON.stringify(vapid)); }
  webpush.setVapidDetails(process.env.VAPID_SUBJECT || 'mailto:admin@example.com', vapid.publicKey, vapid.privateKey);
}

/* ---------- helpers ---------- */
const KEY_CLEAN = /[^A-HJ-NP-Z2-9]/g;
const KEY_RE = /^[A-HJ-NP-Z2-9]{16}$/;
function profileId(req) {
  const raw = String(req.headers['x-sync-key'] || '').toUpperCase().replace(KEY_CLEAN, '');
  if (!KEY_RE.test(raw)) return null;
  return crypto.createHash('sha256').update('clock-sync:' + raw).digest('hex');   // the raw code is never stored
}
function setCommon(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
}
function cors(res) {
  res.setHeader('Access-Control-Allow-Origin', CORS_ORIGIN);
  res.setHeader('Access-Control-Allow-Methods', 'GET,PUT,POST,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type,X-Sync-Key');
  res.setHeader('Access-Control-Max-Age', '86400');
}
function send(res, status, obj) {
  const body = JSON.stringify(obj);
  setCommon(res);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(Object.assign(new Error('too large'), { status: 413 })); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}); }
      catch (e) { reject(Object.assign(new Error('bad json'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}
const hits = new Map();
function limited(req) {
  const ip = req.socket.remoteAddress || 'x', now = Date.now();
  let h = hits.get(ip);
  if (!h || now > h.reset) { h = { n: 0, reset: now + 60000 }; hits.set(ip, h); }
  return ++h.n > (+process.env.RATE_LIMIT || 240);
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (now > v.reset) hits.delete(k); }, 60000).unref();

function localParts(date, tz) {
  const f = new Intl.DateTimeFormat('en-GB', { timeZone: tz, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
  const o = {};
  for (const x of f.formatToParts(date)) o[x.type] = x.value;
  return { day: `${o.year}-${o.month}-${o.day}`, hm: `${o.hour}:${o.minute}` };
}
function validTz(tz) { try { new Intl.DateTimeFormat('en', { timeZone: tz }); return typeof tz === 'string' && tz.length < 60; } catch (e) { return false; } }

/* ---------- API ---------- */
async function api(req, res, url) {
  cors(res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  if (limited(req)) return send(res, 429, { error: 'rate limit' });
  const p = url.pathname;
  if (p === '/api/health') return send(res, 200, { ok: true, push: !!vapid });
  if (p === '/api/push/key' && req.method === 'GET') return send(res, 200, { key: vapid ? vapid.publicKey : null });

  const id = profileId(req);
  if (!id) return send(res, 401, { error: 'missing or invalid sync code' });
  const prof = store.profiles[id];

  if (p === '/api/state' && req.method === 'GET') {
    return send(res, 200, { rev: prof ? prof.rev : 0, state: prof ? prof.state : null });
  }
  if (p === '/api/state' && req.method === 'PUT') {
    const body = await readBody(req);
    const st = body && body.state;
    if (!st || typeof st !== 'object' || Array.isArray(st)) return send(res, 400, { error: 'bad state' });
    if (st.alarms && Object.keys(st.alarms).length > 200) return send(res, 400, { error: 'too many alarms' });
    const rev = parseInt(url.searchParams.get('rev') || '0', 10) || 0;
    const cur = prof ? prof.rev : 0;
    if (rev !== cur) return send(res, 409, { error: 'conflict', rev: cur });
    if (!prof && Object.keys(store.profiles).length >= MAX_PROFILES) return send(res, 507, { error: 'server full' });
    const np = prof || (store.profiles[id] = { rev: 0, subs: [], fired: {} });
    np.state = st; np.rev = cur + 1; np.updated = Date.now();
    save();
    return send(res, 200, { rev: np.rev });
  }
  if (p === '/api/push/subscribe' && req.method === 'POST') {
    if (!webpush) return send(res, 501, { error: 'push disabled' });
    const b = await readBody(req), s = b.subscription;
    if (!s || typeof s.endpoint !== 'string' || !/^https:\/\//.test(s.endpoint) || s.endpoint.length > 700 || !s.keys || typeof s.keys.p256dh !== 'string' || typeof s.keys.auth !== 'string') return send(res, 400, { error: 'bad subscription' });
    const tz = validTz(b.tz) ? b.tz : 'UTC';
    const np = prof || (store.profiles[id] = { rev: 0, state: null, subs: [], fired: {} });
    np.subs = (np.subs || []).filter((x) => x.endpoint !== s.endpoint);
    np.subs.push({ endpoint: s.endpoint, keys: { p256dh: s.keys.p256dh, auth: s.keys.auth }, tz });
    if (np.subs.length > 10) np.subs.shift();
    save();
    return send(res, 200, { ok: true });
  }
  if (p === '/api/push/unsubscribe' && req.method === 'POST') {
    const b = await readBody(req);
    if (prof) { prof.subs = (prof.subs || []).filter((x) => x.endpoint !== b.endpoint); save(); }
    return send(res, 200, { ok: true });
  }
  return send(res, 404, { error: 'not found' });
}

/* ---------- static files (the PWA) ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json', '.webmanifest': 'application/manifest+json', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8' };
function serveStatic(req, res, url) {
  if (req.method !== 'GET' && req.method !== 'HEAD') { setCommon(res); res.writeHead(405); return res.end(); }
  let rel;
  try { rel = decodeURIComponent(url.pathname); } catch (e) { setCommon(res); res.writeHead(400); return res.end(); }
  if (rel.endsWith('/')) rel += 'index.html';
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!file.startsWith(PUBLIC_DIR + path.sep)) { setCommon(res); res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, data) => {
    setCommon(res);
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
    const ext = path.extname(file).toLowerCase();
    const noCache = ext === '.html' || ext === '.webmanifest' || path.basename(file) === 'sw.js';
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', 'Cache-Control': noCache ? 'no-cache' : 'public, max-age=86400' });
    res.end(req.method === 'HEAD' ? undefined : data);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) await api(req, res, url); else serveStatic(req, res, url);
  } catch (e) {
    if (!res.headersSent) send(res, e.status || 500, { error: e.status ? e.message : 'server error' }); else res.end();
    if (!e.status) console.error(e);
  }
});

/* ---------- alarm scheduler (push) ---------- */
function shortHash(s) { return crypto.createHash('sha1').update(s).digest('hex').slice(0, 8); }
async function schedulerTick(now = new Date()) {
  if (!webpush) return;
  let changed = false;
  for (const prof of Object.values(store.profiles)) {
    if (!prof.subs || !prof.subs.length || !prof.state || !prof.state.alarms) continue;
    prof.fired = prof.fired || {};
    for (const sub of prof.subs.slice()) {
      let lp; try { lp = localParts(now, sub.tz || 'UTC'); } catch (e) { continue; }
      for (const a of Object.values(prof.state.alarms)) {
        if (!a || a.del || !a.on || a.t !== lp.hm || typeof a.id !== 'string') continue;
        const fk = shortHash(sub.endpoint) + ':' + a.id, stamp = lp.day + ' ' + lp.hm;
        if (prof.fired[fk] === stamp) continue;
        prof.fired[fk] = stamp; changed = true;
        try {
          await webpush.sendNotification(sub, JSON.stringify({ title: '⏰ Alarm', body: lp.hm, tag: 'alarm-' + a.id }), { TTL: 120, urgency: 'high' });
        } catch (err) {
          if (err && (err.statusCode === 404 || err.statusCode === 410)) { prof.subs = prof.subs.filter((x) => x.endpoint !== sub.endpoint); }
        }
      }
    }
    const keys = Object.keys(prof.fired);
    if (keys.length > 500) keys.slice(0, keys.length - 300).forEach((k) => delete prof.fired[k]);
  }
  if (changed) save();
}
let schedulerHandle = null;
function start(port = PORT) {
  return new Promise((resolve) => {
    server.listen(port, () => {
      console.log(`Clock server listening on http://localhost:${server.address().port}  (push: ${vapid ? 'on' : 'off'})`);
      if (webpush) schedulerHandle = setInterval(() => schedulerTick().catch(() => {}), 15000);
      resolve(server);
    });
  });
}
function stop() { if (schedulerHandle) clearInterval(schedulerHandle); flushSync(); return new Promise((r) => server.close(r)); }

if (require.main === module) start();
module.exports = { start, stop, localParts, schedulerTick, store };
