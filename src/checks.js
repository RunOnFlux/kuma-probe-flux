/**
 * The checks a probe runs, one per monitor it was given. Each returns { up, ms, msg } and never
 * throws: a failure is a result ("down"), not an error of the probe (`safeCheck` holds that line
 * for anything a check did not foresee, since one bad monitor must not stop the process).
 *
 * Types mirror Uptime Kuma's own monitors closely enough that a probe and Kuma agree on what
 * "up" means: http (accepted status codes, optional keyword), port (TCP connect), ping (ICMP via
 * busybox ping), dns (resolves the record type), each turned round by upside-down mode. Anything
 * else is not mirrored (see SUPPORTED).
 *
 * WHAT A PROBE WILL NOT DO, whoever asks: reach a private, loopback or link-local address (the
 * node's own network is not the owner's to monitor, and a fake helper must not use a probe to scan
 * it), send anything but GET/HEAD, or read more than 2 MB of a page.
 */
import net from 'node:net';
import dns from 'node:dns/promises';
import { execFile } from 'node:child_process';

// json-query is left out: without its expression a probe would report UP where Kuma reports DOWN.
export const SUPPORTED = ['http', 'keyword', 'port', 'ping', 'dns'];
export const METHODS = ['GET', 'HEAD'];
const MAX_BODY = 2 * 1024 * 1024;

const now = () => performance.now();
const result = (up, started, msg) => ({ up, ms: Math.round(now() - started), msg: String(msg || '').slice(0, 200) });
// A check the probe will not run: down, and never turned round by upside-down mode.
const refused = (started, msg) => ({ ...result(false, started, msg), refused: true });

const PRIVATE = new net.BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]]) PRIVATE.addSubnet(a, p, 'ipv4');
for (const [a, p] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10]]) PRIVATE.addSubnet(a, p, 'ipv6');
const bare = (h) => String(h || '').replace(/^\[|\]$/g, '').toLowerCase();
/** Is this host a private, loopback or link-local address, or a name for the local machine/LAN? */
export const isPrivateHost = (host) => {
  // Only the tests turn this off: their targets sit on a private Docker network.
  if (process.env.PROBE_ALLOW_PRIVATE === '1') return false;
  const h = bare(host);
  if (!h || h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  const v = net.isIP(h);
  if (!v) return false;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
  return mapped ? PRIVATE.check(mapped[1], 'ipv4') : PRIVATE.check(h, v === 6 ? 'ipv6' : 'ipv4');
};

/**
 * The address to use for `host`, after looking it up: refused (null) when the name or any address
 * it resolves to is private, so "127.1", a name pointing at the LAN and FluxOS's own
 * fluxnode.service (link-local, from /etc/hosts) are all refused, not only literal addresses.
 */
export async function vetHost(host, lookup = dns.lookup) {
  const h = bare(host);
  if (isPrivateHost(h)) return null;
  if (process.env.PROBE_ALLOW_PRIVATE === '1') return h;
  let addrs;
  try { addrs = await lookup(h, { all: true }); } catch { return h; } // unresolvable: the check itself says so
  if (!addrs.length || addrs.some((a) => isPrivateHost(a.address))) return null;
  return addrs[0].address;
}

/** "200-299" / "301" lists → a test for a status code. Kuma's default is 200-299. */
export const acceptsStatus = (ranges) => {
  const list = (ranges?.length ? ranges : ['200-299']).map((r) => String(r).split('-').map(Number));
  return (code) => list.some(([lo, hi]) => (hi === undefined ? code === lo : code >= lo && code <= hi));
};

/** The body, read up to MAX_BODY; a bigger page is cut there, as a keyword sits near the top. */
async function readCapped(res) {
  if (!res.body) return '';
  const reader = res.body.getReader(); const parts = []; let size = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    parts.push(value); size += value.length;
    if (size >= MAX_BODY) { await reader.cancel().catch(() => {}); break; }
  }
  return Buffer.concat(parts).subarray(0, MAX_BODY).toString('utf8');
}

async function http(check, timeoutMs) {
  const started = now();
  let url;
  try { url = new URL(check.url); } catch { return refused(started, 'bad URL'); }
  if (!/^https?:$/.test(url.protocol)) return refused(started, 'not an http(s) URL');
  const method = String(check.method || 'GET').toUpperCase();
  if (!METHODS.includes(method)) return refused(started, `method ${method} not checked by a probe`);
  const signal = AbortSignal.timeout(timeoutMs);
  try {
    // Redirects followed here, hop by hop, so every target is vetted like the first one.
    let res;
    for (let hops = Number(check.maxredirects ?? 10); ; hops -= 1) {
      if (!/^https?:$/.test(url.protocol)) return refused(started, 'not an http(s) URL');
      if (!(await vetHost(url.hostname))) return refused(started, 'private address, not checked by a probe');
      res = await fetch(url, { method, redirect: 'manual', signal, headers: { 'user-agent': 'Uptime-Kuma-Probe/1 (Flux)' } });
      const to = res.status >= 300 && res.status < 400 ? res.headers.get('location') : null;
      if (!to || hops <= 0) break;
      await res.body?.cancel().catch(() => {});
      url = new URL(to, url);
    }
    const body = check.keyword ? await readCapped(res) : (await res.body?.cancel().catch(() => {}), '');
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

async function port(check, timeoutMs) {
  const started = now();
  const p = Number(check.port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) return refused(started, `bad port ${check.port}`);
  const host = await vetHost(check.hostname);
  if (!host) return refused(started, 'private address, not checked by a probe');
  return new Promise((resolve) => {
    // The vetted address, not the name again: a second lookup could answer differently.
    const sock = net.connect({ host, port: p });
    const done = (up, msg) => { sock.destroy(); resolve(result(up, started, msg)); };
    sock.setTimeout(timeoutMs, () => done(false, 'timeout'));
    sock.once('connect', () => done(true, 'open'));
    sock.once('error', (e) => done(false, e.code || e.message));
  });
}

async function ping(check, timeoutMs) {
  const started = now();
  // Never an option to ping: a hostname starting with '-' would be read as one.
  if (/^-/.test(String(check.hostname || ''))) return refused(started, 'bad hostname');
  const host = await vetHost(check.hostname);
  if (!host) return refused(started, 'private address, not checked by a probe');
  const secs = String(Math.max(1, Math.ceil(timeoutMs / 1000)));
  return new Promise((resolve) => {
    execFile('ping', ['-c', '1', '-W', secs, String(host)], { timeout: timeoutMs + 1000 }, (err, out) => {
      const m = /time[=<]([\d.]+)\s*ms/.exec(out || '');
      if (err || !m) return resolve(result(false, started, 'no reply'));
      resolve({ up: true, ms: Math.round(Number(m[1])), msg: 'reply' });
    });
  });
}

/**
 * Kuma's resolver field: one server or several, comma-separated, each an IP, an IP with a port
 * (1.1.1.1:53, [2606:4700::1111]:53) or a hostname. Node's resolver takes only addresses, so
 * hostnames are looked up first. Returns addresses for setServers, or throws a message.
 */
export async function resolverServers(field) {
  const out = [];
  for (const raw of String(field || '').split(',').map((s) => s.trim()).filter(Boolean)) {
    const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(raw) || /^([^:]+)(?::(\d+))?$/.exec(raw) || [raw, raw];
    let host = m[1]; const portNo = m[2];
    if (!net.isIP(host)) host = (await dns.lookup(host)).address;
    if (isPrivateHost(host)) throw new Error('private resolver, not used by a probe');
    out.push(portNo ? (net.isIPv6(host) ? `[${host}]:${portNo}` : `${host}:${portNo}`) : host);
  }
  return out;
}

async function resolveDns(check, timeoutMs) {
  const started = now();
  try {
    const resolver = new dns.Resolver({ timeout: timeoutMs, tries: 1 });
    // Kuma keeps the resolver's port in the monitor's port field.
    const p = Number(check.port);
    const withPort = (srv) => (Number.isInteger(p) && p > 0 && p !== 53 && !/\]:\d+$|^[^:]+:\d+$/.test(srv)
      ? (net.isIPv6(srv) ? `[${srv}]:${p}` : `${srv}:${p}`) : srv);
    const servers = (await resolverServers(check.dns_resolve_server)).map(withPort);
    if (servers.length) resolver.setServers(servers);
    const type = String(check.dns_resolve_type || 'A').toUpperCase();
    // A PTR monitor names an address; Kuma asks for its reverse record.
    const records = type === 'PTR' && net.isIP(check.hostname)
      ? await resolver.reverse(check.hostname)
      : await resolver.resolve(check.hostname, type);
    return result(records.length > 0, started, records.length ? JSON.stringify(records).slice(0, 120) : 'no records');
  } catch (e) {
    return result(false, started, e.code || e.message);
  }
}

/** Runs one check. `timeoutMs` defaults to 80% of the interval, as Kuma does, capped at 48 s. */
export async function runCheck(check) {
  const timeoutMs = Math.min(48000, Math.max(2000, Math.round((check.timeout ? check.timeout * 1000 : (Number(check.interval) || 60) * 800))));
  let r;
  switch (check.type) {
    case 'http': case 'keyword': r = await http(check, timeoutMs); break;
    case 'port': r = await port(check, timeoutMs); break;
    case 'ping': r = await ping(check, timeoutMs); break;
    case 'dns': r = await resolveDns(check, timeoutMs); break;
    default: return { up: false, ms: 0, msg: `unsupported type ${check.type}` };
  }
  // Upside-down: Kuma calls it up when the check fails. The message still says what happened.
  return check.upsideDown && !r.refused ? { ...r, up: !r.up } : r;
}

/** `run(check)`, but a throw becomes a "down" result: one odd monitor cannot stop the probe. */
export async function safeCheck(run, check) {
  try {
    return await run(check);
  } catch (e) {
    return { up: false, ms: 0, msg: `probe error: ${String(e?.message || e).slice(0, 150)}` };
  }
}
