import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { newKeyPair, seal, open } from '../src/seal.js';
import { runCheck, acceptsStatus } from '../src/checks.js';
import { probeable, checkOf } from '../src/kumaAdmin.js';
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
  } finally { srv.close(); }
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

// The registrar with the network and Kuma replaced by stand-ins.
const fakeFlux = (over = {}) => ({
  spec: async (app) => ({ kuma: { owner: 'OWNER', probePort: 31002 }, probes: { owner: 'OWNER', probePort: 32000 }, theirs: { owner: 'SOMEONE', probePort: 33000 } }[app]),
  locations: async (app) => ({ probes: [{ ip: '5.5.5.5', apiPort: 16127 }], kuma: [{ ip: '9.9.9.9', apiPort: 16127 }], theirs: [{ ip: '5.5.5.5', apiPort: 16127 }] }[app] || []),
  nodePlace: async () => ({ countryCode: 'DE', country: 'Germany', city: 'Frankfurt' }),
  ...over,
});
const fakeKuma = () => {
  const added = [];
  return {
    added,
    probeable, checkOf,
    connect: async () => ({
      all: () => [{ id: 7, active: 1, type: 'http', name: 'Shop', url: 'https://shop.example', interval: 60 }, { id: 8, active: 1, type: 'http', name: 'Admin', url: 'https://a.example', basic_auth_user: 'x', interval: 60 }],
      ensureGroup: async (key, name) => { added.push(name); return 100; },
      ensureChild: async (key, group, m, label) => { added.push(`${m.name} · ${label}`); return `tok-${m.id}`; },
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
