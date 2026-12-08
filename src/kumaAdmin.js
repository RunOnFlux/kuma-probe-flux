/**
 * The helper's way into the owner's Uptime Kuma, without the password and past 2FA, the same way
 * Kuma itself remembers a login: a JWT { username, h } signed with `jwtSecret` from Kuma's own
 * settings, where h = shake256(password hash, 16). Kuma checks h on every `loginByToken`, so a
 * changed password invalidates the token; the helper signs a fresh one on each connection.
 *
 * READ-ONLY ON KUMA'S FILES. The data folder is mounted from the Kuma component and synced to the
 * standbys, so the helper never opens the live database (SQLite would add -shm/-wal changes of its
 * own): it copies kuma.db and kuma.db-wal to /tmp and reads the copy.
 *
 * WHAT IT MAY CHANGE: only monitors it created, recognised by their description prefix
 * (`kuma-probe:` for a probe's group, `kuma-probe-child:` for its monitors). It never edits or
 * deletes anything else, and it never deletes at all.
 */
import fs from 'node:fs';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { io } from 'socket.io-client';
import { SUPPORTED } from './checks.js';

const DATA = process.env.KUMA_DATA || '/kuma';
const INTERNAL = process.env.KUMA_INTERNAL || 'http://127.0.0.1:3001';
export const GROUP_TAG = 'kuma-probe:';
export const CHILD_TAG = 'kuma-probe-child:';

const b64url = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');

export function ownerToken(dataDir = DATA) {
  if (!fs.existsSync(`${dataDir}/kuma.db`)) throw new Error(`no Uptime Kuma database in ${dataDir}`);
  const tmp = fs.mkdtempSync('/tmp/kuma-');
  try {
    for (const f of ['kuma.db', 'kuma.db-wal']) if (fs.existsSync(`${dataDir}/${f}`)) fs.copyFileSync(`${dataDir}/${f}`, `${tmp}/${f}`);
    const db = new DatabaseSync(`${tmp}/kuma.db`);
    const secret = db.prepare("SELECT value FROM setting WHERE `key` = 'jwtSecret'").get()?.value;
    const user = db.prepare('SELECT username, password FROM user WHERE active = 1 ORDER BY id LIMIT 1').get();
    db.close();
    if (!secret || !user) throw new Error('Uptime Kuma has no admin account yet');
    const h = crypto.createHash('shake256', { outputLength: 16 }).update(user.password).digest('hex');
    const head = b64url({ alg: 'HS256', typ: 'JWT' });
    const body = b64url({ username: user.username, h, iat: Math.floor(Date.now() / 1000) });
    const sig = crypto.createHmac('sha256', secret).update(`${head}.${body}`).digest('base64url');
    return `${head}.${body}.${sig}`;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/** Monitors the probes may copy: supported types, active, and nothing that carries a credential. */
export function probeable(m) {
  if (!m || !m.active || !SUPPORTED.includes(m.type)) return false;
  if (String(m.description || '').startsWith(GROUP_TAG) || String(m.description || '').startsWith(CHILD_TAG)) return false;
  if (m.basic_auth_user || m.basic_auth_pass || m.headers?.trim?.() || m.body?.trim?.() || m.tlsCert || m.tlsKey || m.proxyId) return false;
  if (m.authMethod && m.authMethod !== 'null' && m.authMethod !== 'none') return false;
  if (m.url) { try { const u = new URL(m.url); if (u.username || u.password) return false; } catch { return false; } }
  return true;
}

/** What a probe gets for one monitor: the target and its options, never more. */
export const checkOf = (m) => ({
  id: m.id, type: m.type, interval: m.interval, timeout: m.timeout,
  url: m.url, method: m.method, keyword: m.keyword, invertKeyword: !!m.invertKeyword,
  accepted_statuscodes: m.accepted_statuscodes, maxredirects: m.maxredirects,
  hostname: m.hostname, port: m.port, dns_resolve_type: m.dns_resolve_type, dns_resolve_server: m.dns_resolve_server,
});

const PUSH_BASE = {
  type: 'push', resendInterval: 0, maxretries: 0, accepted_statuscodes: ['200-299'], notificationIDList: {},
  conditions: '[]', kafkaProducerBrokers: [], kafkaProducerSaslOptions: {},
};

/** One session as the owner: list, and add/edit only the helper's own monitors. */
export async function connect({ url = INTERNAL, token = ownerToken() } = {}) {
  const s = io(url, { transports: ['websocket'], reconnection: false, timeout: 10000 });
  const call = (ev, ...a) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(`${ev}: no answer`)), 20000);
    s.emit(ev, ...a, (r) => { clearTimeout(t); res(r); });
  });
  let monitors = {};
  const listed = new Promise((res) => s.on('monitorList', (list) => { monitors = list; res(); }));
  // Kuma answers only after its greeting; a call sent earlier is dropped.
  await new Promise((res, rej) => {
    s.once('loginRequired', res); s.once('setup', () => rej(new Error('Uptime Kuma has no admin account yet')));
    s.once('connect_error', rej);
  });
  const login = await call('loginByToken', token);
  if (!login.ok) { s.close(); throw new Error(`login: ${login.msg}`); }
  await Promise.race([listed, new Promise((r) => setTimeout(r, 10000))]);

  const all = () => Object.values(monitors);
  const refresh = async () => { const p = new Promise((r) => s.once('monitorList', (l) => { monitors = l; r(); })); await Promise.race([p, new Promise((r) => setTimeout(r, 3000))]); };

  async function ensureGroup(key, name) {
    const found = all().find((m) => m.type === 'group' && m.description === `${GROUP_TAG}${key}`);
    if (found) return found.id;
    const r = await call('add', { ...PUSH_BASE, type: 'group', name, description: `${GROUP_TAG}${key}`, interval: 60, retryInterval: 60 });
    if (!r.ok) throw new Error(`group: ${r.msg}`);
    return r.monitorID;
  }

  /** The probe's push monitor for one of the owner's monitors, created once and reused. */
  async function ensureChild(key, groupId, owner, label) {
    const tag = `${CHILD_TAG}${key}:${owner.id}`;
    const found = all().find((m) => m.description === tag);
    if (found?.pushToken) return found.pushToken;
    const pushToken = crypto.randomBytes(24).toString('base64url');
    const interval = Math.max(60, owner.interval * 2 + 10);
    const r = await call('add', { ...PUSH_BASE, name: `${owner.name} · ${label}`, description: tag, parent: groupId, pushToken, interval, retryInterval: interval });
    if (!r.ok) throw new Error(`monitor: ${r.msg}`);
    return pushToken;
  }

  return { all, refresh, ensureGroup, ensureChild, close: () => s.close() };
}
