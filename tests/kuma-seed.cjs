// Runs inside the Uptime Kuma container: creates the admin, one plain HTTP monitor the probes may
// copy, and one with basic auth they must never get.
const { io } = require('/app/node_modules/socket.io-client');
const s = io('http://127.0.0.1:3001', { transports: ['websocket'] });
const call = (ev, ...a) => new Promise((r) => s.emit(ev, ...a, r));
const base = {
  type: 'http', interval: 20, retryInterval: 20, resendInterval: 0, maxretries: 0, accepted_statuscodes: ['200-299'],
  notificationIDList: {}, method: 'GET', maxredirects: 10, kafkaProducerBrokers: [], kafkaProducerSaslOptions: {}, conditions: '[]',
};
let started = false;
const go = async () => {
  if (started) return; started = true;
  const st = await call('setup', 'admin', process.env.KUMA_TEST_PASS);
  const lg = await call('login', { username: 'admin', password: process.env.KUMA_TEST_PASS, token: '' });
  const a = await call('add', { ...base, name: 'Site', url: 'http://ci-target/' });
  const b = await call('add', { ...base, name: 'Admin', url: 'http://ci-target/admin', authMethod: 'basic', basic_auth_user: 'u', basic_auth_pass: 'p' });
  console.log('seed', st.ok, lg.ok, a.ok, b.ok);
  process.exit(st.ok && lg.ok && a.ok && b.ok ? 0 : 1);
};
// Kuma registers its handlers only after its greeting.
s.on('setup', go); s.on('loginRequired', () => setTimeout(go, 300));
setTimeout(() => { console.log('seed timeout'); process.exit(1); }, 60000);
