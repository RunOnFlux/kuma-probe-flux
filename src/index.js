/**
 * kuma-probe. ROLE=helper runs beside Uptime Kuma (registration + the node's own probe);
 * ROLE=probe is a probe app in a country of the owner's choosing.
 *
 *   KUMA_APP       the Uptime Kuma app's name (both roles)
 *   PROBE_APP      this probe app's name (probe role; the helper is the node probe of KUMA_APP)
 *   KUMA_INTERNAL  Kuma inside the app's own network (helper role), http://fluxuptimekuma_<app>:3001
 *   LISTEN_PORT    the container port, 8080 by default. The public (host) port is whatever the app
 *                  was registered with: both sides read it from the app's spec on the Flux network.
 */
import http from 'node:http';
import { newKeyPair } from './seal.js';
import { startHelper } from './helper.js';
import { startProbe } from './probe.js';

const env = (k, d) => { const v = process.env[k] ?? d; if (v === undefined || v === '') throw new Error(`${k} is not set`); return v; };
const role = process.env.ROLE || 'probe';
const kumaApp = env('KUMA_APP');
const port = Number(env('LISTEN_PORT', '8080'));
const keys = newKeyPair();

if (role === 'helper') {
  startHelper({ port, kumaApp, pub: keys.pub });
  startProbe({ kumaApp, probeApp: kumaApp, keys });
} else {
  http.createServer((req, res) => {
    const ok = req.method === 'GET' && req.url === '/pub';
    res.writeHead(ok ? 200 : 404, { 'content-type': 'application/json' });
    res.end(JSON.stringify(ok ? { pub: keys.pub } : { error: 'not found' }));
  }).listen(port);
  startProbe({ kumaApp, probeApp: env('PROBE_APP'), keys });
}
console.log(`kuma-probe ${role} for ${kumaApp} started`);
