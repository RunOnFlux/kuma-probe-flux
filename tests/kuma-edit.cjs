// Runs inside the Uptime Kuma container: `drop <name>` deletes the owner's monitor of that name,
// `add <name>` adds a plain HTTP one, as the owner would in the UI.
const { io } = require('/app/node_modules/socket.io-client');
const [op, name] = process.argv.slice(2);
const s = io('http://127.0.0.1:3001', { transports: ['websocket'] });
const call = (ev, ...a) => new Promise((r) => s.emit(ev, ...a, r));
let list = null;
s.on('monitorList', (l) => { list = l; });
const go = async () => {
  const lg = await call('login', { username: 'admin', password: process.env.KUMA_TEST_PASS, token: '' });
  for (let i = 0; i < 50 && !list; i += 1) await new Promise((r) => setTimeout(r, 100));
  let r;
  if (op === 'drop') {
    const m = Object.values(list || {}).find((x) => x.name === name);
    r = m ? await call('deleteMonitor', m.id) : { ok: false, msg: 'no such monitor' };
  } else {
    r = await call('add', {
      type: 'http', interval: 20, retryInterval: 20, resendInterval: 0, maxretries: 0, accepted_statuscodes: ['200-299'],
      notificationIDList: {}, method: 'GET', maxredirects: 10, kafkaProducerBrokers: [], kafkaProducerSaslOptions: {}, conditions: '[]',
      name, url: 'http://ci-target/',
    });
  }
  console.log(op, name, lg.ok, r.ok, r.msg || '');
  process.exit(lg.ok && r.ok ? 0 : 1);
};
s.on('loginRequired', () => setTimeout(go, 300));
setTimeout(() => { console.log('edit timeout'); process.exit(1); }, 60000);
