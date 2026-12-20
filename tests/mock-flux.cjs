// Stands in for api.runonflux.io in the image test: the Kuma app (helper on 8080), a probe app of the
// same owner, and an app of another owner, at fixed IPs on the test network.
const http = require('node:http');
const IMG = 'runonflux/kuma-probe-flux:ci';
const data = {
  '/apps/appspecifications/kuma': { owner: 'OWNER', compose: [{ repotag: 'louislam/uptime-kuma:2', ports: [3001] }, { repotag: IMG, ports: [8080] }] },
  '/apps/appspecifications/probes': { owner: 'OWNER', compose: [{ repotag: IMG, ports: [8080] }] },
  '/apps/appspecifications/theirs': { owner: 'SOMEONE', compose: [{ repotag: IMG, ports: [8080] }] },
  // Kuma's node as Flux lists it is NOT the helper container's address (on a real node that
  // address arrives from the Docker gateway): the helper must register its own probe in process.
  // .10 is where the probe app reaches the helper.
  '/apps/location/kuma': [{ ip: '172.30.0.99' }, { ip: '172.30.0.10' }],
  '/apps/location/probes': [{ ip: '172.30.0.20' }],
  '/apps/location/theirs': [{ ip: '172.30.0.30' }],
};
http.createServer(async (req, res) => {
  // PUT replaces an answer: the test moves a probe to a new IP the way Flux's list would.
  if (req.method === 'PUT') {
    let b = ''; for await (const c of req) b += c;
    data[req.url] = JSON.parse(b);
    res.writeHead(204); return res.end();
  }
  const d = data[req.url];
  res.writeHead(d ? 200 : 404, { 'content-type': 'application/json' });
  res.end(JSON.stringify(d ? { status: 'success', data: d } : { status: 'error', data: 'not found' }));
}).listen(9000);
