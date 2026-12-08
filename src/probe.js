/**
 * The probe loop: register with the owner's Kuma, run what it was given at each monitor's own
 * interval, push every result, and register again every ten minutes so new monitors are picked up
 * and a moved Kuma is found again.
 *
 * Results go to Kuma's public address over HTTPS, derived from the Kuma app's name and never taken
 * from the helper's answer, so a fake helper cannot redirect them.
 */
import * as fluxApi from './flux.js';
import { open } from './seal.js';
import { runCheck } from './checks.js';

const REREGISTER_MS = 10 * 60 * 1000;
const log = (...a) => console.log(new Date().toISOString(), ...a);

export async function registerOnce({ kumaApp, probeApp, keys, flux = fluxApi }) {
  const { probePort: helperPort } = await flux.spec(kumaApp);
  if (!helperPort) throw new Error(`${kumaApp} has no kuma-probe helper`);
  const nodes = await flux.locations(kumaApp);
  let last = 'no Kuma nodes';
  for (const n of nodes) {
    try {
      const r = await fetch(`http://${n.ip}:${helperPort}/register`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ app: probeApp, pub: keys.pub }), signal: AbortSignal.timeout(60000),
      });
      const body = await r.json().catch(() => ({}));
      if (r.ok) return open(keys.privateKey, body);
      last = `${n.ip}: ${r.status} ${body.error || ''}`;
    } catch (e) { last = `${n.ip}: ${e.message}`; }
  }
  throw new Error(`registration failed (${last})`);
}

export async function push(base, token, { up, ms, msg }) {
  const q = new URLSearchParams({ status: up ? 'up' : 'down', msg, ping: String(ms) });
  const r = await fetch(`${base}/api/push/${encodeURIComponent(token)}?${q}`, { signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error(`push ${r.status}`);
}

export function startProbe({ kumaApp, probeApp, keys, flux = fluxApi }) {
  const base = process.env.KUMA_PUSH_BASE || flux.kumaPublicUrl(kumaApp);
  let timers = [];
  const schedule = ({ label, checks }) => {
    timers.forEach(clearTimeout); timers = [];
    log(`registered as ${label}: ${checks.length} checks`);
    for (const c of checks) {
      const tick = async () => {
        const res = await runCheck(c);
        await push(base, c.token, { ...res, msg: `${label}: ${res.msg}` }).catch((e) => log(`push failed for monitor ${c.id}: ${e.message}`));
      };
      // Spread the first round over a few seconds rather than firing every check at once.
      timers.push(setTimeout(tick, Math.random() * 5000));
      timers.push(setInterval(tick, Math.max(20, c.interval) * 1000));
    }
  };
  const cycle = async () => {
    try { schedule(await registerOnce({ kumaApp, probeApp, keys, flux })); } catch (e) { log(e.message); }
  };
  cycle();
  return setInterval(cycle, REREGISTER_MS);
}
