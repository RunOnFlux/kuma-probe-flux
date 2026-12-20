// Runs inside the Uptime Kuma container: prints the probes' push monitors and their last status as JSON.
const sqlite3 = require('/app/node_modules/@louislam/sqlite3');
const db = new sqlite3.Database('/app/data/kuma.db', sqlite3.OPEN_READONLY);
db.all(`SELECT m.id, m.name, m.description, m.type, m.active,
          (SELECT h.status FROM heartbeat h WHERE h.monitor_id = m.id ORDER BY h.id DESC LIMIT 1) AS status
        FROM monitor m WHERE m.description LIKE 'kuma-probe%' ORDER BY m.id`, (e, rows) => {
  if (e) { console.error(e.message); process.exit(1); }
  console.log(JSON.stringify(rows));
  db.close();
});
