import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { newKeyPair, keyPairAt, seal, open } from '../src/seal.js';
import { runCheck, acceptsStatus, safeCheck, isPrivateHost, resolverServers, vetHost } from '../src/checks.js';
import { startProbe } from '../src/probe.js';
import { probeable, checkOf, goneGroups, GONE_GRACE_MS, keyFingerprint, groupKeyOf } from '../src/kumaAdmin.js';
import { createRegistrar, rateLimiter } from '../src/helper.js';
import { splitIp, isProbeImage } from '../src/flux.js';

test('a sealed answer opens only with the probe key', () => {
  const probe = newKeyPair(); const other = newKeyPair();
  const box = seal(probe.pub, { checks: [{ token: 'secret' }] });
  assert.deepEqual(open(probe.privateKey, box), { checks: [{ token: 'secret' }] });
  assert.throws(() => open(other.privateKey, box));
  assert.throws(() => open(probe.privateKey, { ...box, data: Buffer.from('tampered').toString('base64') }));
});

test('status code ranges read like Kuma’s', () => {
  const ok = acceptsStatus(['200-299', '301']);
  assert.equal(ok(204), true); assert.equal(ok(301), true); assert.equal(ok(302), false);
  assert.equal(acceptsStatus([])(200), true);
});

test('http, keyword and port checks', async () => {
  process.env.PROBE_ALLOW_PRIVATE = '1';
  const srv = http.createServer((req, res) => { res.writeHead(req.url === '/bad' ? 503 : 200); res.end('hello world'); }).listen(0);
  const port = srv.address().port; const base = `http://127.0.0.1:${port}`;
  try {
    assert.equal((await runCheck({ type: 'http', url: base, interval: 20 })).up, true);
    assert.equal((await runCheck({ type: 'http', url: `${base}/bad`, interval: 20 })).up, false);
    assert.equal((await runCheck({ type: 'keyword', url: base, keyword: 'world', interval: 20 })).up, true);
    assert.equal((await runCheck({ type: 'keyword', url: base, keyword: 'nope', interval: 20 })).up, false);
    assert.equal((await runCheck({ type: 'keyword', url: base, keyword: 'nope', invertKeyword: true, interval: 20 })).up, true);
    assert.equal((await runCheck({ type: 'port', hostname: '127.0.0.1', port, interval: 20 })).up, true);
    const closed = net.createServer().listen(0); const cport = closed.address().port; closed.close();
    assert.equal((await runCheck({ type: 'port', hostname: '127.0.0.1', port: cport, interval: 20 })).up, false);
    // Upside-down turns a result round.
    assert.equal((await runCheck({ type: 'http', url: `${base}/bad`, interval: 20, upsideDown: true })).up, true);
  } finally { srv.close(); delete process.env.PROBE_ALLOW_PRIVATE; }
});

test('a probe will not reach private addresses, send other methods, or crash on an odd monitor', async () => {
  for (const h of ['127.0.0.1', '10.1.2.3', '192.168.1.1', '172.20.0.1', '169.254.169.254', '::1', '[fe80::1]', 'localhost', 'router.local', '::ffff:10.0.0.1']) assert.equal(isPrivateHost(h), true, h);
  for (const h of ['1.1.1.1', 'example.com', '2606:4700::1111']) assert.equal(isPrivateHost(h), false, h);
  const r = await runCheck({ type: 'http', url: 'http://169.254.169.254/latest', interval: 20, upsideDown: true });
  assert.equal(r.up, false); assert.match(r.msg, /private/);
  assert.equal((await runCheck({ type: 'http', url: 'https://example.com', method: 'DELETE', interval: 20 })).up, false);
  assert.equal((await runCheck({ type: 'port', hostname: 'example.com', port: 70000, interval: 20 })).up, false);
  assert.equal((await runCheck({ type: 'ping', hostname: '-f', interval: 20 })).up, false);
  // Kuma accepts a resolver list; it was a throw that killed the process.
  assert.deepEqual(await resolverServers('1.1.1.1, 8.8.8.8:53,[2606:4700::1111]:53'), ['1.1.1.1', '8.8.8.8:53', '[2606:4700::1111]:53']);
  await assert.rejects(resolverServers('192.168.0.1'));
  const bad = await safeCheck(async () => { throw new Error('boom'); }, {});
  assert.equal(bad.up, false); assert.match(bad.msg, /boom/);
});

test('a probe node missing from the list is paused only after the grace period', () => {
  const seen = new Map();
  const groups = [{ id: 1, type: 'group', active: 1, description: 'kuma-probe:probes:1.1.1.1' }, { id: 2, type: 'group', active: 1, description: 'kuma-probe:probes:2.2.2.2' }];
  assert.deepEqual(goneGroups(groups, 'probes', ['1.1.1.1'], 0, seen), []);
  assert.deepEqual(goneGroups(groups, 'probes', ['1.1.1.1'], GONE_GRACE_MS - 1, seen), []);
  // Back in the list: the clock starts again.
  assert.deepEqual(goneGroups(groups, 'probes', ['1.1.1.1', '2.2.2.2'], GONE_GRACE_MS, seen), []);
  assert.deepEqual(goneGroups(groups, 'probes', ['1.1.1.1'], GONE_GRACE_MS + 1, seen), []);
  assert.deepEqual(goneGroups(groups, 'probes', ['1.1.1.1'], 2 * GONE_GRACE_MS + 1, seen).map((g) => g.id), [2]);
});

test('a paused group listed again forgets when it first went missing', () => {
  const seen = new Map();
  const group = (active) => [{ id: 7, type: 'group', active, description: 'kuma-probe:probes:3.3.3.3' }];
  goneGroups(group(1), 'probes', [], 0, seen);
  // Paused, then its node is listed again while it stays paused.
  goneGroups(group(0), 'probes', ['3.3.3.3'], 10, seen);
  assert.equal(seen.has('probes:3.3.3.3'), false);
  // A later lag starts a fresh clock rather than pausing at once.
  assert.deepEqual(goneGroups(group(1), 'probes', [], GONE_GRACE_MS + 5, seen), []);
});

test('names that resolve to private addresses are refused too', async () => {
  const fake = (addr) => async () => [{ address: addr }];
  assert.equal(await vetHost('internal.example', fake('10.0.0.8')), null);
  assert.equal(await vetHost('fluxnode.service', fake('169.254.43.43')), null);
  assert.equal(await vetHost('example.com', fake('93.184.215.14')), '93.184.215.14');
  assert.equal(await vetHost('127.1', fake('127.0.0.1')), null);
});

test('ignored TLS errors, other methods and private targets are not handed to probes', () => {
  const base = { id: 1, active: 1, type: 'http', url: 'https://example.com', interval: 60 };
  assert.equal(probeable({ ...base, ignoreTls: true }), false);
  assert.equal(probeable({ ...base, method: 'POST' }), false);
  assert.equal(probeable({ ...base, method: 'head' }), true);
  assert.equal(probeable({ ...base, url: 'http://10.0.0.5/' }), false);
  assert.equal(probeable({ id: 2, active: 1, type: 'port', hostname: '192.168.1.10', port: 22, interval: 60 }), false);
  assert.equal(checkOf({ ...base, upsideDown: 1 }).upsideDown, true);
  const dnsMon = { id: 3, active: 1, type: 'dns', hostname: 'example.com', interval: 60 };
  assert.equal(probeable(dnsMon), true);
  assert.equal(probeable({ ...dnsMon, conditions: '[{"variable":"record","operator":"contains","value":"1.2"}]' }), false);
  assert.equal(probeable({ ...dnsMon, conditions: '[]' }), true);
});

test('the probe retries soon until it is registered, then keeps its timers', async () => {
  const waits = []; let calls = 0; let resolveDone;
  const done = new Promise((r) => { resolveDone = r; });
  const clock = {
    setTimeout: (fn, ms) => { if (ms >= 15000) { waits.push(ms); if (waits.length < 4) queueMicrotask(fn); else resolveDone(); } return 1; },
    clearTimeout: () => {}, setInterval: () => 2, clearInterval: () => {},
  };
  const answer = { label: 'DE', checks: [{ id: 7, token: 't', type: 'http', url: 'https://example.com', interval: 60 }] };
  const register = async () => { calls += 1; if (calls < 3) throw new Error('403'); return answer; };
  const p = startProbe({ kumaApp: 'kuma', probeApp: 'p', keys: {}, flux: { kumaPublicUrl: () => 'https://x' }, register, clock });
  await done; p.stop();
  assert.deepEqual(waits.slice(0, 2), [15000, 30000]);
  assert.ok(waits[2] >= 600000 && waits[3] >= 600000, `after success the usual round (${waits})`);
});

test('nothing with a credential reaches a probe', () => {
  const base = { id: 1, active: 1, type: 'http', url: 'https://example.com', interval: 60 };
  assert.equal(probeable(base), true);
  assert.equal(probeable({ ...base, basic_auth_user: 'u' }), false);
  assert.equal(probeable({ ...base, headers: '{"Authorization":"x"}' }), false);
  assert.equal(probeable({ ...base, body: '{"a":1}' }), false);
  assert.equal(probeable({ ...base, authMethod: 'oauth2-cc' }), false);
  assert.equal(probeable({ ...base, url: 'https://user:pw@example.com' }), false);
  assert.equal(probeable({ ...base, tlsKey: 'k' }), false);
  assert.equal(probeable({ ...base, type: 'push' }), false);
  assert.equal(probeable({ ...base, type: 'json-query' }), false);
  assert.equal(probeable({ ...base, active: 0 }), false);
  assert.equal(probeable({ ...base, description: 'kuma-probe-child:x:1' }), false);
  const sent = checkOf({ ...base, basic_auth_pass: 'never', headers: 'never' });
  assert.equal(JSON.stringify(sent).includes('never'), false);
});

test('UPnP location entries carry the API port', () => {
  assert.deepEqual(splitIp('1.2.3.4'), { ip: '1.2.3.4', apiPort: 16127 });
  assert.deepEqual(splitIp('1.2.3.4:16137'), { ip: '1.2.3.4', apiPort: 16137 });
});

test('the key is shown by the component on the kuma-probe image', () => {
  assert.equal(isProbeImage('runonflux/kuma-probe-flux:latest'), true);
  assert.equal(isProbeImage('runonflux/kuma-probe:1'), true);
  assert.equal(isProbeImage('kuma-probe'), true);
  assert.equal(isProbeImage('ghcr.io/runonflux/kuma-probe@sha256:ab'), true);
  assert.equal(isProbeImage('louislam/uptime-kuma:2'), false);
  assert.equal(isProbeImage('evil/kuma-probe-fake:1'), false);
});

test('the rate limiter holds per IP', () => {
  const allow = rateLimiter({ perIp: 2, total: 100 });
  assert.equal(allow('a'), true); assert.equal(allow('a'), true); assert.equal(allow('a'), false); assert.equal(allow('b'), true);
});

test('one address flooding does not lock the others out', () => {
  const allow = rateLimiter({ perIp: 6, total: 60 });
  for (let i = 0; i < 500; i += 1) allow('flood');
  assert.equal(allow('probe'), true);
});

// The registrar with the network and Kuma replaced by stand-ins.
const fakeFlux = (over = {}) => ({
  spec: async (app) => ({ kuma: { owner: 'OWNER', probePort: 31002 }, probes: { owner: 'OWNER', probePort: 32000 }, theirs: { owner: 'SOMEONE', probePort: 33000 } }[app]),
  locations: async (app) => ({ probes: [{ ip: '5.5.5.5', apiPort: 16127 }], kuma: [{ ip: '9.9.9.9', apiPort: 16127 }], theirs: [{ ip: '5.5.5.5', apiPort: 16127 }] }[app] || []),
  nodePlace: async () => ({ countryCode: 'DE', country: 'Germany', city: 'Frankfurt' }),
  ...over,
});
const SHOP = { id: 7, active: 1, type: 'http', name: 'Shop', url: 'https://shop.example', interval: 60 };
const ADMIN = { id: 8, active: 1, type: 'http', name: 'Admin', url: 'https://a.example', basic_auth_user: 'x', interval: 60 };
const fakeKuma = (monitors = [SHOP, ADMIN]) => {
  const added = []; const parked = [];
  return {
    added, parked,
    probeable, checkOf, keyFingerprint,
    connect: async () => ({
      all: () => monitors,
      ensureGroup: async (key, name) => { added.push(name); return 100; },
      ensureChild: async (key, group, m, label) => { added.push(`${m.name} · ${label}`); return `tok-${m.id}`; },
      parkEmpty: async (key) => { parked.push(['empty', key]); },
      parkGone: async (app, ips) => { parked.push(['gone', app, ips]); },
      parkStale: async (key, keep) => { parked.push(['stale', key, keep]); },
      close: () => {},
    }),
  };
};

test('a real probe registers and gets only its sealed checks', async () => {
  const keys = newKeyPair(); const kuma = fakeKuma();
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma, fetchPub: async (ip, port) => (ip === '5.5.5.5' && port === 32000 ? keys.pub : null) });
  const out = await reg({ app: 'probes', pub: keys.pub }, '5.5.5.5');
  assert.equal(out.code, 200);
  const answer = open(keys.privateKey, out.body);
  assert.match(answer.label, /^DE Frankfurt · [0-9a-f]{4}$/);
  assert.deepEqual(answer.checks.map((c) => [c.id, c.token]), [[7, 'tok-7']]);
  assert.ok(kuma.added[0].startsWith('Probe · DE Frankfurt'));
});

test('with nothing to check, no group is made (Kuma shows an empty group as pending)', async () => {
  const keys = newKeyPair(); const kuma = fakeKuma([ADMIN]);
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma, fetchPub: async () => keys.pub });
  const out = await reg({ app: 'probes', pub: keys.pub }, '5.5.5.5');
  assert.equal(out.code, 200);
  assert.deepEqual(open(keys.privateKey, out.body).checks, []);
  assert.deepEqual(kuma.added, []);
  assert.deepEqual(kuma.parked, [['gone', 'probes', ['5.5.5.5']], ['empty', 'probes:5.5.5.5']]);
});

test('the probe monitors of monitors no longer checked are parked', async () => {
  const keys = newKeyPair(); const kuma = fakeKuma();
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma, fetchPub: async () => keys.pub });
  await reg({ app: 'probes', pub: keys.pub }, '5.5.5.5');
  assert.deepEqual(kuma.parked, [['gone', 'probes', ['5.5.5.5']], ['stale', 'probes:5.5.5.5', [7]]]);
});

test('a node that leaves from another address is known by the node it names', async () => {
  const keys = newKeyPair(); let asked;
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma: fakeKuma(), fetchPub: async (ip, port) => { asked = [ip, port]; return keys.pub; } });
  // From 5.5.5.9 (the site's other address), naming its node 5.5.5.5.
  assert.equal((await reg({ app: 'probes', pub: keys.pub, host: '5.5.5.5' }, '5.5.5.9')).code, 200);
  assert.deepEqual(asked, ['5.5.5.5', 32000]);
  // Naming a node the app is not on, or not an address at all, is refused.
  assert.equal((await reg({ app: 'probes', pub: keys.pub, host: '6.6.6.6' }, '5.5.5.9')).code, 403);
  assert.equal((await reg({ app: 'probes', pub: keys.pub, host: 'x; rm' }, '5.5.5.9')).code, 400);
});

test('the helper on Kuma’s node registers in process, without the front door', async () => {
  const keys = newKeyPair(); const kuma = fakeKuma(); let fetched = false;
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma, fetchPub: async () => { fetched = true; return null; } });
  const out = await reg.local({ pub: keys.pub, ip: '9.9.9.9' });
  assert.equal(out.code, 200);
  assert.equal(fetched, false);
  assert.deepEqual(open(keys.privateKey, out.body).checks.map((c) => c.id), [7]);
  // Not listed yet: no group under a guessed place.
  assert.equal((await reg.local({ pub: keys.pub, ip: '1.2.3.4' })).code, 409);
});

test('a named node that is not listed falls back to the source (the env is from container creation)', async () => {
  const keys = newKeyPair();
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma: fakeKuma(), fetchPub: async () => keys.pub });
  assert.equal((await reg({ app: 'probes', pub: keys.pub, host: '7.7.7.7' }, '5.5.5.5')).code, 200);
});

test('registrations are admitted one at a time', async () => {
  const keys = newKeyPair(); let inside = 0; let most = 0;
  const kuma = fakeKuma();
  const slow = { ...kuma, connect: async () => { const s = await kuma.connect(); return { ...s, ensureGroup: async () => { inside += 1; most = Math.max(most, inside); await new Promise((r) => setTimeout(r, 20)); inside -= 1; return 100; } }; } };
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma: slow, fetchPub: async () => keys.pub });
  const out = await Promise.all([1, 2, 3].map(() => reg({ app: 'probes', pub: keys.pub }, '5.5.5.5')));
  assert.deepEqual(out.map((o) => o.code), [200, 200, 200]);
  assert.equal(most, 1);
});

test('a neighbour app on the same node cannot pass for the probe', async () => {
  const probe = newKeyPair(); const impostor = newKeyPair();
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma: fakeKuma(), fetchPub: async () => probe.pub });
  assert.equal((await reg({ app: 'probes', pub: impostor.pub }, '5.5.5.5')).code, 403);
});

test('another owner’s app, or an IP the app is not on, is refused', async () => {
  const keys = newKeyPair();
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma: fakeKuma(), fetchPub: async () => keys.pub });
  assert.equal((await reg({ app: 'theirs', pub: keys.pub }, '5.5.5.5')).code, 403);
  assert.equal((await reg({ app: 'probes', pub: keys.pub }, '6.6.6.6')).code, 403);
  assert.equal((await reg({ app: 'probes' }, '5.5.5.5')).code, 400);
});

test('the node probe of the Kuma app shows its key on the helper port', async () => {
  const keys = newKeyPair(); let asked;
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma: fakeKuma(), fetchPub: async (ip, port) => { asked = [ip, port]; return keys.pub; } });
  assert.equal((await reg({ app: 'kuma', pub: keys.pub }, '9.9.9.9')).code, 200);
  assert.deepEqual(asked, ['9.9.9.9', 31002]);
});

test('a node where Kuma is not running answers 503', async () => {
  const keys = newKeyPair();
  const kuma = { ...fakeKuma(), connect: async () => { throw new Error('ECONNREFUSED'); } };
  const reg = createRegistrar({ kumaApp: 'kuma', flux: fakeFlux(), kuma, fetchPub: async () => keys.pub });
  assert.equal((await reg({ app: 'probes', pub: keys.pub }, '5.5.5.5')).code, 503);
});

test('the helper port is read from the registered spec, whatever port the deploy drew', async () => {
  const { spec } = await import('../src/flux.js');
  const real = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: true, json: async () => ({ status: 'success', data: { owner: 'OWNER', compose: [
    { name: 'UptimeKuma', repotag: 'louislam/uptime-kuma:2', ports: [34123] },
    { name: 'KumaProbe', repotag: 'runonflux/kuma-probe-flux:latest', ports: [37451] },
  ] } }) });
  try {
    assert.deepEqual(await spec('kuma'), { owner: 'OWNER', probePort: 37451 });
  } finally { globalThis.fetch = real; }
});

test('the probe key survives a restart in its file', async () => {
  const fs = await import('node:fs'); const os = await import('node:os'); const path = await import('node:path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kp-key-'));
  const file = path.join(dir, 'key');
  const first = keyPairAt(file); const again = keyPairAt(file);
  assert.equal(again.pub, first.pub);
  assert.deepEqual(open(again.privateKey, seal(first.pub, { ok: 1 })), { ok: 1 });
  // A file that is not a key gives a new one, not a crash.
  fs.writeFileSync(file, 'garbage');
  assert.notEqual(keyPairAt(file).pub, first.pub);
  // Nowhere to write: a key in memory.
  assert.ok(keyPairAt(path.join(dir, 'missing-dir', 'key')).pub);
  // The volume not writable (as /data may be for the node user): the next place keeps it.
  const tmp = path.join(dir, 'tmp-key');
  const kept = keyPairAt([path.join(dir, 'missing-dir', 'key'), tmp]);
  assert.ok(fs.existsSync(tmp));
  assert.equal(keyPairAt([path.join(dir, 'missing-dir', 'key'), tmp]).pub, kept.pub);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a probe group names its node and its key', () => {
  const fp = keyFingerprint('PUB');
  assert.match(fp, /^[0-9a-f]{16}$/);
  assert.deepEqual(groupKeyOf(`kuma-probe:probes:1.2.3.4:16127 #${fp}`), { key: 'probes:1.2.3.4:16127', fp });
  // Groups made before the fingerprint still read as theirs.
  assert.deepEqual(groupKeyOf('kuma-probe:probes:1.2.3.4'), { key: 'probes:1.2.3.4', fp: null });
  assert.equal(groupKeyOf('kuma-probe-child:probes:1.2.3.4:7'), null);
  // A group with a fingerprint still counts as gone when its node is.
  const g = [{ id: 3, type: 'group', active: 1, description: `kuma-probe:probes:9.9.9.9 #${fp}` }];
  const seen = new Map();
  goneGroups(g, 'probes', [], 0, seen);
  assert.deepEqual(goneGroups(g, 'probes', [], GONE_GRACE_MS, seen).map((x) => x.key), ['probes:9.9.9.9']);
});
