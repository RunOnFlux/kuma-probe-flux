// Stands in for api.runonflux.io in the image test: the Kuma app (helper on 8080), a probe app of the
// same owner, and an app of another owner, at fixed IPs on the test network.
const http = require('node:http');
const IMG = 'runonflux/kuma-probe-flux:ci';
const data = {
  '/apps/appspecifications/kuma': { owner: 'OWNER', compose: [{ repotag: 'louislam/uptime-kuma:2', ports: [3001] }, { repotag: IMG, ports: [8080] }] },
  '/apps/appspecifications/probes': { owner: 'OWNER', compose: [{ repotag: IMG, ports: [8080] }] },
  '/apps/appspecifications/theirs': { owner: 'SOMEONE', compose: [{ repotag: IMG, ports: [8080] }] },
  '/apps/location/kuma': [{ ip: '172.30.0.10' }],
  '/apps/location/probes': [{ ip: '172.30.0.20' }],
  '/apps/location/theirs': [{ ip: '172.30.0.30' }],
};
http.createServer((req, res) => {
  const d = data[req.url];
  res.writeHead(d ? 200 : 404, { 'content-type': 'application/json' });
  res.end(JSON.stringify(d ? { status: 'success', data: d } : { status: 'error', data: 'not found' }));
}).listen(9000);
