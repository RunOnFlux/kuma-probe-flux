/**
 * The probe loop: register with the owner's Kuma, run what it was given at each monitor's own
 * interval, push every result, and register again every ten minutes so new monitors are picked up
 * and a moved Kuma is found again. Until the first registration succeeds it retries sooner (15 s
 * doubling to 2 min): a fresh instance is usually not in Flux's location list for its first
 * seconds, and Kuma may still be starting or have no admin yet.
 *
 * Results go to Kuma's public address over HTTPS, derived from the Kuma app's name and never taken
 * from the helper's answer, so a fake helper cannot redirect them.
 */
import * as fluxApi from './flux.js';
import { open } from './seal.js';
import { runCheck, safeCheck } from './checks.js';

const REREGISTER_MS = 10 * 60 * 1000;
const RETRY_MS = [15000, 30000, 60000, 120000];
import { MAX_CHECKS } from './limits.js';
const log = (...a) => console.log(new Date().toISOString(), ...a);

/** This node's public address as FluxOS gives it to the container, or null. */
export const nodeHostIp = (env = process.env) => (env.FLUX_NODE_HOST_IP || '').trim() || null;

export async function registerOnce({ kumaApp, probeApp, keys, flux = fluxApi, host = nodeHostIp(), skipIp = null }) {
  const { probePort: helperPort } = await flux.spec(kumaApp);
  if (!helperPort) throw new Error(`${kumaApp} has no kuma-probe helper`);
  const nodes = (await flux.locations(kumaApp)).filter((n) => n.ip !== skipIp);
  if (!nodes.length) throw new Error('registration failed (no other Kuma nodes)');
  const answers = [];
  for (const n of nodes) {
    try {
      const r = await fetch(`http://${n.ip}:${helperPort}/register`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ app: probeApp, pub: keys.pub, ...(host ? { host } : {}) }), signal: AbortSignal.timeout(60000),
      });
      const body = await r.json().catch(() => ({}));
      if (r.ok) return open(keys.privateKey, body);
      answers.push(`${n.ip}: ${r.status} ${body.error || ''}`.trim());
    } catch (e) { answers.push(`${n.ip}: ${e.message}`); }
  }
  // Every node's answer: the one where Kuma runs is the one that matters, and it is not always last.
  throw new Error(`registration failed (${answers.join('; ')})`);
}

export async function push(base, token, { up, ms, msg }) {
  const q = new URLSearchParams({ status: up ? 'up' : 'down', msg, ping: String(ms) });
  const r = await fetch(`${base}/api/push/${encodeURIComponent(token)}?${q}`, { signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error(`push ${r.status}`);
}

// The whole definition: any edit of a monitor in Kuma (codes, method, resolver…) reschedules.
const signature = (checks) => JSON.stringify(checks);

/**
 * `register` returns the opened answer { label, checks }; the default asks the Kuma app's nodes.
 * The helper passes its own, which registers in process first (index.js).
 */
export function startProbe({ kumaApp, probeApp, keys, flux = fluxApi, register, clock = globalThis }) {
  const base = process.env.KUMA_PUSH_BASE || flux.kumaPublicUrl(kumaApp);
  const doRegister = register || (() => registerOnce({ kumaApp, probeApp, keys, flux }));
  let timers = []; let current = null; let failures = 0; let next = null;
  const clear = () => { timers.forEach((t) => { clock.clearTimeout(t); clock.clearInterval(t); }); timers = []; };
  const schedule = ({ label, checks }) => {
    if (!Array.isArray(checks) || checks.length > MAX_CHECKS) throw new Error(`refused an answer with ${checks?.length} checks`);
    const sig = `${label}|${signature(checks)}`;
    // The same list as before: keep the running timers, so a monitor with an interval longer
    // than ten minutes is still checked at its own interval.
    if (sig === current) return;
    current = sig;
    clear();
    log(`registered as ${label}: ${checks.length} checks`);
    for (const c of checks) {
      const tick = async () => {
        try {
          const res = await safeCheck(runCheck, c);
          await push(base, c.token, { ...res, msg: `${label}: ${res.msg}` });
        } catch (e) { log(`monitor ${c.id}: ${e.message}`); }
      };
      // Spread the first round over a few seconds rather than firing every check at once.
      timers.push(clock.setTimeout(tick, Math.random() * 5000));
      timers.push(clock.setInterval(tick, Math.max(20, Number(c.interval) || 60) * 1000));
    }
  };
  const cycle = async () => {
    let wait;
    try {
      schedule(await doRegister());
      failures = 0;
      wait = REREGISTER_MS + Math.random() * 60000;
    } catch (e) {
      log(e.message);
      // Before the first success, soon; after it, the old list keeps running and the usual round comes.
      wait = current === null ? RETRY_MS[Math.min(failures, RETRY_MS.length - 1)] : REREGISTER_MS;
      failures += 1;
    }
    next = clock.setTimeout(cycle, wait);
  };
  cycle();
  return { stop: () => { clock.clearTimeout(next); clear(); } };
}
