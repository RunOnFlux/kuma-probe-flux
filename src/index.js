/**
 * kuma-probe. ROLE=helper runs beside Uptime Kuma (registration + the node's own probe);
 * ROLE=probe is a probe app in a country of the owner's choosing.
 *
 *   KUMA_APP           the Uptime Kuma app's name (both roles)
 *   PROBE_APP          this probe app's name (probe role; the helper is the node probe of KUMA_APP)
 *   KUMA_INTERNAL      Kuma inside the app's own network (helper role), http://fluxuptimekuma_<app>:3001
 *   LISTEN_PORT        the container port, 8080 by default. The public (host) port is whatever the app
 *                      was registered with: both sides read it from the app's spec on the Flux network.
 *   FLUX_NODE_HOST_IP  set by FluxOS: this node's public address. Sent with a registration so a node
 *                      that leaves the internet from another address is still recognised; the helper
 *                      uses it to know which node it is on. Without it the helper finds its node by
 *                      its own key, and the probe is recognised by where its connection comes from.
 *   PROBE_KEY_FILE     where the probe keeps its key across restarts. By default the app's volume,
 *                      /data/kuma-probe.key, or /tmp/kuma-probe.key where /data is not writable.
 */
import http from 'node:http';
import * as flux from './flux.js';
import { keyPairAt, open } from './seal.js';
import { startHelper, createRegistrar } from './helper.js';
import { startProbe, registerOnce, nodeHostIp } from './probe.js';

const env = (k, d) => { const v = process.env[k] ?? d; if (v === undefined || v === '') throw new Error(`${k} is not set`); return v; };
const role = process.env.ROLE || 'probe';
const kumaApp = env('KUMA_APP');
const port = Number(env('LISTEN_PORT', '8080'));
// Kept across restarts (seal.js keyPairAt): after a node's IP changes, the same key moves the
// probe's group in Kuma to the new address instead of starting another.
const keys = keyPairAt(process.env.PROBE_KEY_FILE ? [process.env.PROBE_KEY_FILE] : ['/data/kuma-probe.key', '/tmp/kuma-probe.key']);

/** The node this helper runs on: FluxOS says so, or it is the Kuma node whose helper port shows our key. */
async function ownNodeIp({ byKeyOnly = false } = {}) {
  const given = byKeyOnly ? null : nodeHostIp();
  if (given) return given;
  const { probePort } = await flux.spec(kumaApp);
  for (const n of await flux.locations(kumaApp)) {
    const pub = await fetch(`http://${n.ip}:${probePort}/pub`, { signal: AbortSignal.timeout(5000) })
      .then((r) => (r.ok ? r.json() : null)).then((b) => b?.pub).catch(() => null);
    if (pub === keys.pub) return n.ip;
  }
  return null;
}

if (role === 'helper') {
  const registrar = createRegistrar({ kumaApp });
  startHelper({ port, kumaApp, pub: keys.pub, registrar });
  let ip = null;
  // The helper's own probe: in process where Kuma runs on this node (its own public address would
  // reach it from the Docker gateway and be refused), through another node's helper elsewhere.
  const register = async () => {
    ip = ip || await ownNodeIp();
    if (ip) {
      let here = await registrar.local({ pub: keys.pub, ip });
      // Not listed: FLUX_NODE_HOST_IP is from when the container was made and the node's IP may
      // have changed since. Look for this node by its key instead, and keep nothing unlisted.
      if (here.code === 409) {
        ip = await ownNodeIp({ byKeyOnly: true });
        here = ip ? await registrar.local({ pub: keys.pub, ip }) : here;
      }
      if (here.code === 200) return open(keys.privateKey, here.body);
      if (here.code === 409) ip = null;
    }
    return registerOnce({ kumaApp, probeApp: kumaApp, keys, skipIp: ip });
  };
  startProbe({ kumaApp, probeApp: kumaApp, keys, register });
} else {
  http.createServer((req, res) => {
    const ok = req.method === 'GET' && req.url === '/pub';
    res.writeHead(ok ? 200 : 404, { 'content-type': 'application/json' });
    res.end(JSON.stringify(ok ? { pub: keys.pub } : { error: 'not found' }));
  }).listen(port);
  startProbe({ kumaApp, probeApp: env('PROBE_APP'), keys });
}
// Docker stops a container with SIGTERM; node as PID 1 ignores it unless told, and is killed 10 s later.
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => process.exit(0));
console.log(`kuma-probe ${role} for ${kumaApp} started`);
