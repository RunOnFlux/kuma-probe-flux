/**
 * The helper: the component that runs beside Uptime Kuma on all three of its nodes. It serves
 * one thing, POST /register, and also publishes its own probe key at GET /pub (it is the node
 * probe of the node it runs on). Only the node where Kuma is running can register: elsewhere the
 * login fails and the answer is 503, and the probe tries the next node.
 *
 * WHO MAY REGISTER, all of it checked, none of it taken from the request alone:
 *   1. The connection comes straight from a node the probe app runs on (Flux's location list).
 *   2. The probe app belongs to the same owner as this Kuma app (both specs, from the Flux API).
 *   3. The key in the request is the one served on the probe app's own port on that node. Every
 *      app on a node shares its IP, but only the probe app owns that port, so a neighbour app
 *      cannot pass for the probe.
 * The answer (targets, push tokens) is sealed to that key (seal.js).
 */
import http from 'node:http';
import crypto from 'node:crypto';
import * as fluxApi from './flux.js';
import * as kumaApi from './kumaAdmin.js';
import { seal } from './seal.js';

const json = (res, code, body) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
const clientIp = (req) => String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
const shortId = (s) => crypto.createHash('sha256').update(s).digest('hex').slice(0, 4);

async function readBody(req, limit = 4096) {
  let size = 0; const parts = [];
  for await (const c of req) { size += c.length; if (size > limit) throw new Error('too large'); parts.push(c); }
  return JSON.parse(Buffer.concat(parts).toString('utf8') || '{}');
}

/** Per-IP and overall request budget per minute. */
export function rateLimiter({ perIp = 6, total = 60 } = {}) {
  let windowStart = Date.now(); const seen = new Map(); let count = 0;
  return (ip) => {
    if (Date.now() - windowStart > 60000) { windowStart = Date.now(); seen.clear(); count = 0; }
    const n = (seen.get(ip) || 0) + 1; seen.set(ip, n); count++;
    return n <= perIp && count <= total;
  };
}

export function createRegistrar({ kumaApp, flux = fluxApi, kuma = kumaApi, fetchPub }) {
  const getPub = fetchPub || (async (ip, port) => {
    const r = await fetch(`http://${ip}:${port}/pub`, { signal: AbortSignal.timeout(5000) });
    return r.ok ? (await r.json()).pub : null;
  });

  return async function register({ app, pub }, ip) {
    if (!app || !pub || typeof app !== 'string' || typeof pub !== 'string') return { code: 400, body: { error: 'app and pub required' } };
    const own = await flux.spec(kumaApp);
    const probeSpec = app === kumaApp ? own : await flux.spec(app);
    if (!probeSpec.owner || probeSpec.owner !== own.owner) return { code: 403, body: { error: 'not the same owner' } };
    const entry = (await flux.locations(app)).find((l) => l.ip === ip);
    if (!entry) return { code: 403, body: { error: 'not a node of that app' } };
    // The port of the app's kuma-probe component: the helper's for Kuma's own nodes, the probe's elsewhere.
    const { probePort } = probeSpec;
    if (!probePort || (await getPub(ip, probePort).catch(() => null)) !== pub) return { code: 403, body: { error: 'key not served by the probe' } };

    let session;
    try { session = await kuma.connect(); } catch (e) { return { code: 503, body: { error: `kuma not here: ${e.message}` } }; }
    try {
      const place = await flux.nodePlace(entry).catch(() => ({ countryCode: '??', country: 'Unknown', city: '' }));
      const key = `${app}:${ip}`;
      const label = `${place.countryCode}${place.city ? ` ${place.city}` : ''} · ${shortId(key)}`;
      const group = await session.ensureGroup(key, `Probe · ${label}`);
      const checks = [];
      for (const m of session.all().filter(kuma.probeable)) {
        checks.push({ ...kuma.checkOf(m), token: await session.ensureChild(key, group, m, label) });
      }
      return { code: 200, body: seal(pub, { label, checks }) };
    } finally {
      session.close();
    }
  };
}

export function startHelper({ port, kumaApp, pub, registrar = createRegistrar({ kumaApp }) }) {
  const allow = rateLimiter();
  const server = http.createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/pub') return json(res, 200, { pub });
      if (req.method !== 'POST' || req.url !== '/register') return json(res, 404, { error: 'not found' });
      const ip = clientIp(req);
      if (!allow(ip)) return json(res, 429, { error: 'slow down' });
      const out = await registrar(await readBody(req), ip);
      return json(res, out.code, out.body);
    } catch (e) {
      return json(res, 500, { error: String(e.message || e).slice(0, 200) });
    }
  });
  server.listen(port);
  return server;
}
