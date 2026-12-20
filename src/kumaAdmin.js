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
 * deletes anything else, and it never deletes at all: one of its own that has nothing left to
 * report is paused, and resumed when it has again.
 */
import fs from 'node:fs';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { io } from 'socket.io-client';
import { SUPPORTED, METHODS, isPrivateHost } from './checks.js';

const DATA = process.env.KUMA_DATA || '/kuma';
const INTERNAL = process.env.KUMA_INTERNAL || 'http://127.0.0.1:3001';
export const GROUP_TAG = 'kuma-probe:';
export const CHILD_TAG = 'kuma-probe-child:';

const log = (...a) => console.log(new Date().toISOString(), ...a);
const b64url = (v) => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');

/**
 * The owner's login, read from a copy of Kuma's database, and kept until Kuma refuses it: a
 * registration every few seconds must not copy the whole database each time (it blocks the
 * helper and fills a small disk). A refused login drops it (`forgetToken`) and the next
 * connection reads it again, so a changed password is picked up at once.
 */
let cached = null;
export const forgetToken = () => { cached = null; };
export function cachedOwnerToken(dataDir = DATA, read = ownerToken) {
  if (cached && cached.dir === dataDir) return cached.token;
  const token = read(dataDir);
  cached = { dir: dataDir, token };
  return token;
}

/**
 * A probe group's description: `kuma-probe:<app>:<node>`, then ` #<fingerprint of the probe's
 * key>`. The fingerprint is how a probe that comes back under a new IP (FluxOS restarts it with
 * its key file in place) is known as the one the group was made for. Groups made before it have
 * none, and get it at their probe's next registration.
 */
const FP_MARK = ' #';
export const keyFingerprint = (pub) => crypto.createHash('sha256').update(String(pub)).digest('hex').slice(0, 16);
export function groupKeyOf(description) {
  const d = String(description || '');
  if (!d.startsWith(GROUP_TAG)) return null;
  const rest = d.slice(GROUP_TAG.length);
  const at = rest.indexOf(FP_MARK);
  return at < 0 ? { key: rest, fp: null } : { key: rest.slice(0, at), fp: rest.slice(at + FP_MARK.length) || null };
}
const groupDescription = (key, fp) => `${GROUP_TAG}${key}${fp ? `${FP_MARK}${fp}` : ''}`;

/** How long a probe's node may be missing from Flux's list before its group is paused. */
export const GONE_GRACE_MS = 45 * 60 * 1000;
const missingSince = new Map();

/**
 * Of `groups` (Kuma monitors), the active probe groups of `app` whose node has been missing from
 * `liveIps` for GONE_GRACE_MS or more. `seen` remembers since when each one has been missing.
 */
export function goneGroups(groups, app, liveIps, now = Date.now(), seen = missingSince) {
  const live = new Set(liveIps.map((ip) => `${app}:${ip}`));
  const out = [];
  for (const g of groups) {
    const key = groupKeyOf(g.description)?.key;
    if (g.type !== 'group' || !key?.startsWith(`${app}:`)) continue;
    // Listed again forgets the first-missing time even while the group is paused.
    if (live.has(key)) { seen.delete(key); continue; }
    if (!g.active) continue;
    if (!seen.has(key)) seen.set(key, now);
    if (now - seen.get(key) >= GONE_GRACE_MS) { seen.delete(key); out.push({ id: g.id, key }); }
  }
  return out;
}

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

/**
 * Monitors the probes may copy: supported types, active, nothing that carries a credential, and
 * only what a probe checks the way Kuma does (checks.js: GET/HEAD, public addresses, no ignored
 * TLS errors, which Node's fetch cannot do), so a probe never reports DOWN where Kuma says UP.
 */
export function probeable(m) {
  if (!m || !m.active || !SUPPORTED.includes(m.type)) return false;
  if (m.ignoreTls) return false;
  if ((m.type === 'http' || m.type === 'keyword') && m.method && !METHODS.includes(String(m.method).toUpperCase())) return false;
  if (m.hostname && isPrivateHost(m.hostname)) return false;
  // A DNS monitor's conditions (record value checks) are not mirrored: without them a probe
  // could say UP where Kuma says DOWN.
  if (m.type === 'dns' && hasConditions(m.conditions)) return false;
  if (String(m.description || '').startsWith(GROUP_TAG) || String(m.description || '').startsWith(CHILD_TAG)) return false;
  if (m.basic_auth_user || m.basic_auth_pass || m.headers?.trim?.() || m.body?.trim?.() || m.tlsCert || m.tlsKey || m.proxyId) return false;
  if (m.authMethod && m.authMethod !== 'null' && m.authMethod !== 'none') return false;
  if (m.url && (m.type === 'http' || m.type === 'keyword')) { try { const u = new URL(m.url); if (u.username || u.password || isPrivateHost(u.hostname)) return false; } catch { return false; } }
  return true;
}

const hasConditions = (c) => {
  if (!c) return false;
  try { const v = typeof c === 'string' ? JSON.parse(c) : c; return Array.isArray(v) ? v.length > 0 : Boolean(v); } catch { return true; }
};

/** What a probe gets for one monitor: the target and its options, never more. */
export const checkOf = (m) => ({
  id: m.id, type: m.type, interval: m.interval, timeout: m.timeout,
  url: m.url, method: m.method, keyword: m.keyword, invertKeyword: !!m.invertKeyword,
  accepted_statuscodes: m.accepted_statuscodes, maxredirects: m.maxredirects,
  hostname: m.hostname, port: m.port, dns_resolve_type: m.dns_resolve_type, dns_resolve_server: m.dns_resolve_server,
  upsideDown: !!m.upsideDown,
});

const PUSH_BASE = {
  type: 'push', resendInterval: 0, maxretries: 0, accepted_statuscodes: ['200-299'], notificationIDList: {},
  // An array: Kuma stores it as JSON itself, so a string here was saved encoded twice.
  conditions: [], kafkaProducerBrokers: [], kafkaProducerSaslOptions: {},
};

/** One session as the owner: list, and add/edit only the helper's own monitors. */
export async function connect({ url = INTERNAL, token } = {}) {
  const s = io(url, { transports: ['websocket'], reconnection: false, timeout: 10000 });
  const call = (ev, ...a) => new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error(`${ev}: no answer`)), 20000);
    s.emit(ev, ...a, (r) => { clearTimeout(t); res(r); });
  });
  let monitors = {};
  const listed = new Promise((res) => s.on('monitorList', (list) => { monitors = list; res(); }));
  try {
    // Kuma answers only after its greeting; a call sent earlier is dropped. With "Disable Auth"
    // the greeting is `autoLogin` and there is nothing to log in to.
    const greeting = await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error('no greeting from Uptime Kuma')), 15000);
      s.once('loginRequired', () => { clearTimeout(t); res('login'); });
      s.once('autoLogin', () => { clearTimeout(t); res('auto'); });
      s.once('setup', () => { clearTimeout(t); rej(new Error('Uptime Kuma has no admin account yet')); });
      s.once('connect_error', (e) => { clearTimeout(t); rej(e); });
    });
    if (greeting === 'login') {
      // The database is read only here, where Kuma has answered: a standby without it never copies.
      const login = await call('loginByToken', token || cachedOwnerToken());
      if (!login.ok) { forgetToken(); throw new Error(`login: ${login.msg}`); }
    }
    await Promise.race([listed, new Promise((r) => setTimeout(r, 10000))]);
  } catch (e) {
    s.close();
    throw e;
  }

  const all = () => Object.values(monitors);
  const refresh = async () => { const p = new Promise((r) => s.once('monitorList', (l) => { monitors = l; r(); })); await Promise.race([p, new Promise((r) => setTimeout(r, 3000))]); };

  const groupOf = (key) => all().find((m) => m.type === 'group' && groupKeyOf(m.description)?.key === key);

  /**
   * Changes one of the helper's own monitors the way Kuma's editor does: the whole monitor as Kuma
   * gives it, with `changes` on top (editMonitor sets every field from what it is sent).
   */
  async function editOwn(id, changes) {
    const got = await call('getMonitor', id);
    if (!got?.ok) throw new Error(`getMonitor ${id}: ${got?.msg}`);
    const r = await call('editMonitor', { ...got.monitor, ...changes });
    if (!r?.ok) throw new Error(`editMonitor ${id}: ${r?.msg}`);
    monitors[id] = { ...(monitors[id] || got.monitor), ...changes };
  }

  /**
   * The probe's group, made once and kept: found by its node, or, when the probe has come back
   * under a new IP, by its key, and then moved to the new address with its monitors, their push
   * tokens and their history. Without the move the old group would turn DOWN and stay beside a new
   * one of the same country.
   * @param {string} key `<app>:<node>`
   * @param {string} name The group's name for this registration.
   * @param {{app?: string, fp?: string}} [probe] The app and the fingerprint of the probe's key.
   */
  async function ensureGroup(key, name, { app, fp } = {}) {
    let found = groupOf(key);
    if (!found && fp && app) {
      const moved = all().find((m) => {
        const g = m.type === 'group' && groupKeyOf(m.description);
        return g && g.fp === fp && g.key !== key && g.key.startsWith(`${app}:`);
      });
      if (moved) {
        const from = groupKeyOf(moved.description).key;
        const oldLabel = String(moved.name || '').replace(/^Probe · /, '');
        const newLabel = name.replace(/^Probe · /, '');
        const prefix = `${CHILD_TAG}${from}:`;
        for (const m of all()) {
          const d = String(m.description || '');
          if (!d.startsWith(prefix)) continue;
          const childName = String(m.name || '');
          await editOwn(m.id, {
            description: `${CHILD_TAG}${key}:${d.slice(prefix.length)}`,
            name: oldLabel && childName.endsWith(` · ${oldLabel}`) ? `${childName.slice(0, -oldLabel.length)}${newLabel}` : childName,
          });
        }
        await editOwn(moved.id, { description: groupDescription(key, fp), name });
        missingSince.delete(from);
        log(`probe group moved: ${from} -> ${key}`);
        found = monitors[moved.id];
      }
    }
    if (found) {
      // Made before fingerprints, or the probe's key is new (its container was made anew): the
      // group takes the key served now. Its name stays (a place lookup that failed once must not
      // rename it to "??").
      if (fp && groupKeyOf(found.description).fp !== fp) await editOwn(found.id, { description: groupDescription(key, fp) });
      if (!found.active) await call('resumeMonitor', found.id);
      return found.id;
    }
    const r = await call('add', { ...PUSH_BASE, type: 'group', name, description: groupDescription(key, fp), interval: 60, retryInterval: 60 });
    if (!r.ok) throw new Error(`group: ${r.msg}`);
    return r.monitorID;
  }

  /** The probe's push monitor for one of the owner's monitors, created once and reused. */
  async function ensureChild(key, groupId, owner, label) {
    const tag = `${CHILD_TAG}${key}:${owner.id}`;
    const found = all().find((m) => m.description === tag);
    if (found?.pushToken) {
      if (!found.active) await call('resumeMonitor', found.id);
      return found.pushToken;
    }
    const pushToken = crypto.randomBytes(24).toString('base64url');
    const interval = Math.max(60, owner.interval * 2 + 10);
    const r = await call('add', { ...PUSH_BASE, name: `${owner.name} · ${label}`, description: tag, parent: groupId, pushToken, interval, retryInterval: interval });
    if (!r.ok) throw new Error(`monitor: ${r.msg}`);
    return pushToken;
  }

  /** Pauses this probe's group when it has no monitors to hold (an empty group is PENDING in Kuma). */
  async function parkEmpty(key) {
    const group = groupOf(key);
    if (!group?.active) return;
    await parkStale(key, []);
    await call('pauseMonitor', group.id);
  }

  /** Pauses this probe's monitors whose owner monitor is not among `keepIds`. */
  async function parkStale(key, keepIds) {
    const keep = new Set(keepIds.map(String));
    const prefix = `${CHILD_TAG}${key}:`;
    for (const m of all()) {
      const d = String(m.description || '');
      if (m.active && d.startsWith(prefix) && !keep.has(d.slice(prefix.length))) await call('pauseMonitor', m.id);
    }
  }

  /**
   * Pauses the groups (and their monitors) of `app`'s probes on nodes no longer in its location
   * list: that probe is gone and pushes nothing, so its group would stay DOWN for good. A node
   * that comes back registers again, and ensureGroup resumes it.
   */
  // Flux's list can miss a live node for a while (backends that disagree right after it joins, a
  // missed rebroadcast): only a node missing for GONE_GRACE_MS is taken as gone.
  async function parkGone(app, liveIps) {
    for (const { id, key } of goneGroups(all(), app, liveIps)) {
      await parkStale(key, []);
      await call('pauseMonitor', id);
    }
  }

  return { all, refresh, ensureGroup, ensureChild, parkEmpty, parkStale, parkGone, close: () => s.close() };
}
