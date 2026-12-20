/**
 * The helper: the component that runs beside Uptime Kuma on all of its nodes. It serves one thing,
 * POST /register, and also publishes its own probe key at GET /pub (it is the node probe of the
 * node it runs on). Only the node where Kuma is running can register: elsewhere the login fails
 * and the answer is 503, and the probe tries the next node.
 *
 * WHO MAY REGISTER, all of it checked, none of it taken from the request alone:
 *   1. The node: the request names it (`host`, FluxOS's FLUX_NODE_HOST_IP of the probe's node) or,
 *      without that, it is the connection's source. Either way it must be a node the probe app
 *      runs on (Flux's location list). The source is not enough on its own: a node behind NAT
 *      can leave from another address of its site than the one Flux lists.
 *   2. The probe app belongs to the same owner as this Kuma app (both specs, from the Flux API).
 *   3. The key in the request is the one served on the probe app's own port on that node. Every
 *      app on a node shares its IP, but only the probe app owns that port, so a neighbour app
 *      cannot pass for the probe, and naming another node gets nothing but a sealed answer.
 * The answer (targets, push tokens) is sealed to that key (seal.js).
 *
 * The helper on Kuma's own node is a probe too, and cannot come in through the front door: from
 * inside its container its own public address arrives from the Docker gateway. It registers in
 * process instead (`local`), which needs none of the checks above.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import net from 'node:net';
import * as fluxApi from './flux.js';
import * as kumaApi from './kumaAdmin.js';
import { seal } from './seal.js';
import { MAX_CHECKS } from './limits.js';

const log = (...a) => console.log(new Date().toISOString(), ...a);
const json = (res, code, body) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
const clientIp = (req) => String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
const shortId = (s) => crypto.createHash('sha256').update(s).digest('hex').slice(0, 4);

async function readBody(req, limit = 4096) {
  let size = 0; const parts = [];
  for await (const c of req) { size += c.length; if (size > limit) throw new Error('too large'); parts.push(c); }
  return JSON.parse(Buffer.concat(parts).toString('utf8') || '{}');
}

/**
 * Per-IP and overall request budget per minute. A request refused for its IP does not count
 * towards the total, so one address flooding cannot lock every probe out.
 */
export function rateLimiter({ perIp = 6, total = 60 } = {}) {
  let windowStart = Date.now(); const seen = new Map(); let count = 0;
  return (ip) => {
    if (Date.now() - windowStart > 60000) { windowStart = Date.now(); seen.clear(); count = 0; }
    const n = (seen.get(ip) || 0) + 1; seen.set(ip, n);
    if (n > perIp || count >= total) return false;
    count++;
    return true;
  };
}

export function createRegistrar({ kumaApp, flux = fluxApi, kuma = kumaApi, fetchPub }) {
  const getPub = fetchPub || (async (ip, port) => {
    const r = await fetch(`http://${ip}:${port}/pub`, { signal: AbortSignal.timeout(5000) });
    return r.ok ? (await r.json()).pub : null;
  });

  // One registration at a time: each works from a snapshot of Kuma's monitor list, and two at
  // once would each add the same new group or monitor.
  let queue = Promise.resolve();
  const serial = (fn) => { const run = queue.then(fn, fn); queue = run.catch(() => {}); return run; };

  /** Groups and monitors in Kuma for the probe at `entry` of `app`, sealed to `pub`. */
  const admit = (...a) => serial(() => admitNow(...a));
  async function admitNow(app, entry, pub, liveIps) {
    let session;
    try { session = await kuma.connect(); } catch (e) { return { code: 503, body: { error: `kuma not here: ${e.message}` } }; }
    try {
      const place = await flux.nodePlace(entry).catch(() => ({ countryCode: '??', country: 'Unknown', city: '' }));
      const key = `${app}:${entry.ip}`;
      const label = `${place.countryCode}${place.city ? ` ${place.city}` : ''} · ${shortId(key)}`;
      // Probes of this app on nodes it has left get no more pushes: paused, not red forever.
      if (liveIps) await session.parkGone?.(app, liveIps);
      // As many as a probe takes (probe.js MAX_CHECKS): more would be made here and refused there.
      const targets = session.all().filter(kuma.probeable).slice(0, MAX_CHECKS);
      // Nothing to check yet: no group. Kuma shows an empty group as PENDING forever, which reads
      // as a probe that does not work; the group is made with its first monitor, at a later
      // registration, and one left empty (its monitors deleted) is paused, not deleted.
      if (!targets.length) {
        await session.parkEmpty?.(key);
        return { code: 200, body: seal(pub, { label, checks: [] }) };
      }
      // With the key's fingerprint: a probe back under a new IP takes its old group along (kumaAdmin.js).
      const group = await session.ensureGroup(key, `Probe · ${label}`, { app, fp: kuma.keyFingerprint(pub) });
      const checks = [];
      for (const m of targets) {
        checks.push({ ...kuma.checkOf(m), token: await session.ensureChild(key, group, m, label) });
      }
      // The probe's monitors for monitors that are gone or no longer probeable get no more pushes;
      // paused, they do not turn red and drag the group down with them.
      await session.parkStale?.(key, targets.map((m) => m.id));
      return { code: 200, body: seal(pub, { label, checks }) };
    } finally {
      session.close();
    }
  }

  async function register({ app, pub, host }, ip) {
    if (!app || !pub || typeof app !== 'string' || typeof pub !== 'string') return { code: 400, body: { error: 'app and pub required' } };
    if (host !== undefined && (typeof host !== 'string' || !net.isIP(host))) return { code: 400, body: { error: 'host must be an IP' } };
    const own = await flux.spec(kumaApp);
    const probeSpec = app === kumaApp ? own : await flux.spec(app);
    if (!probeSpec.owner || probeSpec.owner !== own.owner) return { code: 403, body: { error: 'not the same owner' } };
    const where = await flux.locations(app);
    // The named node first, then the connection's source: FLUX_NODE_HOST_IP is set when the
    // container is made and never refreshed, so after a node's IP changes only the source is right.
    const entry = (host && where.find((l) => l.ip === host)) || where.find((l) => l.ip === ip);
    if (!entry) return { code: 403, body: { error: `${host || ip} is not a node of that app` } };
    // The port of the app's kuma-probe component: the helper's for Kuma's own nodes, the probe's elsewhere.
    const { probePort } = probeSpec;
    if (!probePort || (await getPub(entry.ip, probePort).catch(() => null)) !== pub) return { code: 403, body: { error: 'key not served by the probe' } };
    return admit(app, entry, pub, where.map((l) => l.ip));
  }

  /**
   * The helper's own probe, on the node where it runs: in process, so the Docker gateway never
   * stands in for its address. `ip` is this node's (FLUX_NODE_HOST_IP, or found by its key).
   */
  async function local({ pub, ip }) {
    const where = await flux.locations(kumaApp);
    // Not listed yet (the first seconds of an instance): no group under a guessed place; the
    // probe loop tries again in a few seconds.
    const entry = where.find((l) => l.ip === ip);
    if (!entry) return { code: 409, body: { error: `${ip} is not listed for ${kumaApp} yet` } };
    return admit(kumaApp, entry, pub, where.map((l) => l.ip));
  }

  register.local = local;
  return register;
}

export function startHelper({ port, kumaApp, pub, registrar = createRegistrar({ kumaApp }) }) {
  const allow = rateLimiter();
  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/pub') return json(res, 200, { pub });
      if (req.method !== 'POST' || req.url !== '/register') return json(res, 404, { error: 'not found' });
      const ip = clientIp(req);
      if (!allow(ip)) return json(res, 429, { error: 'slow down' });
      const body = await readBody(req);
      const out = await registrar(body, ip);
      // Refusals are what the owner needs to see when a probe stays missing; the key is not logged.
      if (out.code !== 200) log(`register ${String(body?.app).slice(0, 60)} from ${ip}${body?.host ? ` (node ${body.host})` : ''}: ${out.code} ${out.body?.error || ''}`);
      return json(res, out.code, out.body);
    } catch (e) {
      log(`register error: ${e.message}`);
      return json(res, 500, { error: String(e.message || e).slice(0, 200) });
    }
  });
  server.listen(port);
  return server;
}
