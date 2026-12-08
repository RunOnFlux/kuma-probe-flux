/**
 * The checks a probe runs, one per monitor it was given. Each returns { up, ms, msg } and never
 * throws: a failure is a result ("down"), not an error of the probe.
 *
 * Types mirror Uptime Kuma's own monitors closely enough that a probe and Kuma agree on what
 * "up" means: http (accepted status codes, optional keyword), port (TCP connect), ping (ICMP via
 * busybox ping), dns (resolves the record type). Anything else is not mirrored (see SUPPORTED).
 */
import net from 'node:net';
import dns from 'node:dns/promises';
import { execFile } from 'node:child_process';

// json-query is left out: without its expression a probe would report UP where Kuma reports DOWN.
export const SUPPORTED = ['http', 'keyword', 'port', 'ping', 'dns'];

const now = () => performance.now();
const result = (up, started, msg) => ({ up, ms: Math.round(now() - started), msg: String(msg || '').slice(0, 200) });

/** "200-299" / "301" lists → a test for a status code. Kuma's default is 200-299. */
export const acceptsStatus = (ranges) => {
  const list = (ranges?.length ? ranges : ['200-299']).map((r) => String(r).split('-').map(Number));
  return (code) => list.some(([lo, hi]) => (hi === undefined ? code === lo : code >= lo && code <= hi));
};

async function http(check, timeoutMs) {
  const started = now();
  try {
    const res = await fetch(check.url, {
      method: check.method || 'GET',
      redirect: (check.maxredirects ?? 10) > 0 ? 'follow' : 'manual',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { 'user-agent': 'Uptime-Kuma-Probe/1 (Flux)' },
    });
    const body = check.keyword ? await res.text() : (await res.arrayBuffer(), '');
    if (!acceptsStatus(check.accepted_statuscodes)(res.status)) return result(false, started, `HTTP ${res.status}`);
    if (check.keyword) {
      const found = body.includes(check.keyword);
      const up = check.invertKeyword ? !found : found;
      return result(up, started, up ? `HTTP ${res.status}, keyword ok` : `keyword "${check.keyword}" ${found ? 'found' : 'not found'}`);
    }
    return result(true, started, `HTTP ${res.status}`);
  } catch (e) {
    return result(false, started, e.name === 'TimeoutError' ? 'timeout' : (e.cause?.code || e.message));
  }
}

function port(check, timeoutMs) {
  const started = now();
  return new Promise((resolve) => {
    const sock = net.connect({ host: check.hostname, port: Number(check.port) });
    const done = (up, msg) => { sock.destroy(); resolve(result(up, started, msg)); };
    sock.setTimeout(timeoutMs, () => done(false, 'timeout'));
    sock.once('connect', () => done(true, 'open'));
    sock.once('error', (e) => done(false, e.code || e.message));
  });
}

function ping(check, timeoutMs) {
  const started = now();
  const secs = String(Math.max(1, Math.ceil(timeoutMs / 1000)));
  return new Promise((resolve) => {
    execFile('ping', ['-c', '1', '-W', secs, check.hostname], { timeout: timeoutMs + 1000 }, (err, out) => {
      const m = /time[=<]([\d.]+)\s*ms/.exec(out || '');
      if (err || !m) return resolve(result(false, started, 'no reply'));
      resolve({ up: true, ms: Math.round(Number(m[1])), msg: 'reply' });
    });
  });
}

async function resolveDns(check, timeoutMs) {
  const started = now();
  const resolver = new dns.Resolver({ timeout: timeoutMs, tries: 1 });
  if (check.dns_resolve_server) resolver.setServers([check.dns_resolve_server]);
  try {
    const records = await resolver.resolve(check.hostname, check.dns_resolve_type || 'A');
    return result(records.length > 0, started, records.length ? JSON.stringify(records).slice(0, 120) : 'no records');
  } catch (e) {
    return result(false, started, e.code || e.message);
  }
}

/** Runs one check. `timeoutMs` defaults to 80% of the interval, as Kuma does, capped at 48 s. */
export function runCheck(check) {
  const timeoutMs = Math.min(48000, Math.max(2000, Math.round((check.timeout ? check.timeout * 1000 : check.interval * 800))));
  switch (check.type) {
    case 'http': case 'keyword': return http(check, timeoutMs);
    case 'port': return port(check, timeoutMs);
    case 'ping': return ping(check, timeoutMs);
    case 'dns': return resolveDns(check, timeoutMs);
    default: return Promise.resolve({ up: false, ms: 0, msg: `unsupported type ${check.type}` });
  }
}
