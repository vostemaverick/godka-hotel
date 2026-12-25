const { createClient } = require('@libsql/client');

const db = createClient({
  url: process.env.TURSO_DATABASE_URL || 'file:godka-hotel.sqlite',
  authToken: process.env.TURSO_AUTH_TOKEN,
});

let initialized = false;
async function init() {
  if (initialized) return;
  initialized = true;
  await db.executeMultiple(`
  CREATE TABLE IF NOT EXISTS staff (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, username TEXT NOT NULL UNIQUE, password_hash TEXT, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE IF NOT EXISTS room_types (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, base_rate INTEGER NOT NULL, max_guests INTEGER NOT NULL DEFAULT 2, amenities TEXT NOT NULL DEFAULT '', active INTEGER NOT NULL DEFAULT 1);
  CREATE TABLE IF NOT EXISTS rooms (id INTEGER PRIMARY KEY AUTOINCREMENT, number TEXT NOT NULL UNIQUE, room_type_id INTEGER NOT NULL, floor TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'available', notes TEXT NOT NULL DEFAULT '', FOREIGN KEY(room_type_id) REFERENCES room_types(id));
  CREATE TABLE IF NOT EXISTS guests (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, phone TEXT NOT NULL DEFAULT '', email TEXT NOT NULL DEFAULT '', id_number TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE IF NOT EXISTS reservations (id INTEGER PRIMARY KEY AUTOINCREMENT, reference TEXT NOT NULL UNIQUE, guest_id INTEGER NOT NULL, room_id INTEGER, check_in TEXT NOT NULL, check_out TEXT NOT NULL, adults INTEGER NOT NULL DEFAULT 1, children INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'confirmed', source TEXT NOT NULL DEFAULT 'direct', notes TEXT NOT NULL DEFAULT '', total INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(guest_id) REFERENCES guests(id), FOREIGN KEY(room_id) REFERENCES rooms(id));
  CREATE TABLE IF NOT EXISTS folios (id INTEGER PRIMARY KEY AUTOINCREMENT, reservation_id INTEGER NOT NULL UNIQUE, balance INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'open', closed_at TEXT, FOREIGN KEY(reservation_id) REFERENCES reservations(id));
  CREATE TABLE IF NOT EXISTS folio_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, folio_id INTEGER NOT NULL, entry_type TEXT NOT NULL, description TEXT NOT NULL, amount INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(folio_id) REFERENCES folios(id));
  CREATE TABLE IF NOT EXISTS payments (id INTEGER PRIMARY KEY AUTOINCREMENT, reservation_id INTEGER, folio_id INTEGER, provider TEXT NOT NULL DEFAULT 'cash', method TEXT NOT NULL, amount INTEGER NOT NULL, currency TEXT NOT NULL DEFAULT 'KES', status TEXT NOT NULL DEFAULT 'completed', reference TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE IF NOT EXISTS housekeeping (id INTEGER PRIMARY KEY AUTOINCREMENT, room_id INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'clean', assigned_to TEXT NOT NULL DEFAULT '', inspection_status TEXT NOT NULL DEFAULT 'pending', notes TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(room_id) REFERENCES rooms(id));
  CREATE TABLE IF NOT EXISTS maintenance (id INTEGER PRIMARY KEY AUTOINCREMENT, room_id INTEGER, title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', priority TEXT NOT NULL DEFAULT 'normal', status TEXT NOT NULL DEFAULT 'open', assigned_to TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, closed_at TEXT, FOREIGN KEY(room_id) REFERENCES rooms(id));
  CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, action TEXT NOT NULL, entity TEXT NOT NULL DEFAULT '', entity_id TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE IF NOT EXISTS notification_templates (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, channel TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '');
  CREATE TABLE IF NOT EXISTS system_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS passkeys (id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT 'Admin passkey', public_key TEXT NOT NULL, counter INTEGER NOT NULL DEFAULT 0, transports TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
  CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS webauthn_challenges (challenge TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
  `);
  const types = await db.execute('SELECT COUNT(*) AS count FROM room_types');
  if (Number(types.rows[0].count) === 0) {
    await db.executeMultiple(`
      INSERT INTO room_types(name,base_rate,max_guests,amenities) VALUES('Single room',2000,1,'Private bathroom, desk');
      INSERT INTO room_types(name,base_rate,max_guests,amenities) VALUES('Double room',3000,2,'Private bathroom, larger bed');
      INSERT INTO room_types(name,base_rate,max_guests,amenities) VALUES('Family room',4500,5,'Family beds, private bathroom');
    `);
  }
  const tpl = await db.execute('SELECT COUNT(*) AS count FROM notification_templates');
  if (Number(tpl.rows[0].count) === 0) {
    await db.executeMultiple(`
      INSERT INTO notification_templates(name,channel,subject,body) VALUES('Booking confirmation','whatsapp','','Hello {guest_name}, your reservation {reference} is confirmed for {check_in} to {check_out}.');
      INSERT INTO notification_templates(name,channel,subject,body) VALUES('Pre-arrival reminder','sms','','Reminder: {guest_name}, your stay at Godka Hotel starts on {check_in}.');
      INSERT INTO notification_templates(name,channel,subject,body) VALUES('Check-out review','email','Thank you for staying at Godka Hotel','Dear {guest_name}, thank you for staying with us. We would welcome your feedback.');
    `);
  }
}

async function q(sql, args = []) { await init(); const r = await db.execute({ sql, args }); return r.rows; }
async function get(sql, args = []) { const rows = await q(sql, args); return rows[0] || null; }
async function run(sql, args = []) { await init(); const r = await db.execute({ sql, args }); return { lastInsertRowid: Number(r.lastInsertRowid) }; }
async function audit(actor, action, entity, entityId, details) { await run('INSERT INTO audit_logs(actor,action,entity,entity_id,details) VALUES(?,?,?,?,?)', [actor, action, entity, String(entityId || ''), details || '']); }

async function getRoomTypes() { return q('SELECT * FROM room_types WHERE active=1 ORDER BY base_rate'); }
async function listRooms() { return q(`SELECT r.*, rt.name AS room_type, rt.base_rate, rt.max_guests FROM rooms r JOIN room_types rt ON rt.id=r.room_type_id ORDER BY r.number`); }
async function createRoom(data) {
  const saved = await run(`INSERT INTO rooms(number,room_type_id,floor,status,notes) VALUES(?,?,?,?,?)`, [data.number, data.room_type_id, data.floor || '', data.status || 'available', data.notes || '']);
  await run('INSERT INTO housekeeping(room_id,status) VALUES(?,?)', [saved.lastInsertRowid, 'clean']);
  await audit('admin','create_room','room',saved.lastInsertRowid,data.number);
  return get('SELECT * FROM rooms WHERE id=?', [saved.lastInsertRowid]);
}
async function updateRoomStatus(id, status, notes) {
  await run('UPDATE rooms SET status=?,notes=? WHERE id=?', [status, notes || '', id]);
  await audit('admin','update_room_status','room',id,status);
  return get('SELECT * FROM rooms WHERE id=?', [id]);
}
async function deleteRoom(id) {
  const inUse = await get("SELECT id FROM reservations WHERE room_id=? AND status NOT IN ('cancelled','checked_out')", [id]);
  if (inUse) throw new Error('Cannot delete a room that has an active reservation.');
  await run('DELETE FROM housekeeping WHERE room_id=?', [id]);
  await run('DELETE FROM maintenance WHERE room_id=?', [id]);
  await run('DELETE FROM rooms WHERE id=?', [id]);
  await audit('admin','delete_room','room',id,'');
}
async function createReservation(data) {
  const guest = await run(`INSERT INTO guests(name,phone,email,id_number,address) VALUES(?,?,?,?,?)`, [data.guest_name, data.phone || '', data.email || '', data.id_number || '', data.address || '']);
  const nightCount = Math.max(1, Math.round((new Date(data.check_out) - new Date(data.check_in)) / 86400000));
  const room = data.room_id ? await get('SELECT r.*,rt.base_rate FROM rooms r JOIN room_types rt ON rt.id=r.room_type_id WHERE r.id=?', [data.room_id]) : null;
  const total = (room ? room.base_rate : Number(data.room_rate || 0)) * nightCount;
  const reference = 'GH-' + Date.now().toString(36).toUpperCase();
  if (data.room_id) {
    const conflict = await get(`SELECT id FROM reservations WHERE room_id=? AND status NOT IN ('cancelled','checked_out') AND check_in < ? AND check_out > ?`, [data.room_id, data.check_out, data.check_in]);
    if (conflict) throw new Error('The room is already reserved for those dates.');
  }
  const reservation = await run(`INSERT INTO reservations(reference,guest_id,room_id,check_in,check_out,adults,children,status,source,notes,total) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, [reference, guest.lastInsertRowid, data.room_id || null, data.check_in, data.check_out, data.adults || 1, data.children || 0, data.status || 'confirmed', data.source || 'direct', data.notes || '', total]);
  const folio = await run('INSERT INTO folios(reservation_id,balance) VALUES(?,?)', [reservation.lastInsertRowid, total]);
  await run(`INSERT INTO folio_entries(folio_id,entry_type,description,amount) VALUES(?,?, 'Room charges', ?)`, [folio.lastInsertRowid, 'charge', total]);
  if (data.room_id) await run("UPDATE rooms SET status='reserved' WHERE id=?", [data.room_id]);
  await audit('admin','create_reservation','reservation',reservation.lastInsertRowid,reference);
  return reservation.lastInsertRowid;
}
async function listReservations(status) {
  const base = `SELECT r.*,g.id AS guest_id,g.name AS guest_name,g.phone,g.email,g.id_number,g.address,rm.number AS room_number FROM reservations r JOIN guests g ON g.id=r.guest_id LEFT JOIN rooms rm ON rm.id=r.room_id`;
  return status ? q(base + ` WHERE r.status=? ORDER BY r.check_in`, [status]) : q(base + ` ORDER BY r.check_in DESC`);
}
async function updateReservationStatus(id, status) {
  const reservation = await get('SELECT * FROM reservations WHERE id=?', [id]);
  if (!reservation) throw new Error('Reservation not found.');
  await run('UPDATE reservations SET status=? WHERE id=?', [status, id]);
  if (status === 'checked_in' && reservation.room_id) await run("UPDATE rooms SET status='occupied' WHERE id=?", [reservation.room_id]);
  if (status === 'checked_out' && reservation.room_id) { await run("UPDATE rooms SET status='cleaning' WHERE id=?", [reservation.room_id]); await run("UPDATE housekeeping SET status='dirty' WHERE room_id=?", [reservation.room_id]); }
  if (status === 'cancelled' && reservation.room_id) await run("UPDATE rooms SET status='available' WHERE id=?", [reservation.room_id]);
  await audit('admin','update_reservation_status','reservation',id,status);
}
async function listGuests() { return q('SELECT * FROM guests ORDER BY created_at DESC'); }
async function listHousekeeping() { return q(`SELECT h.*,r.number,r.status AS room_status FROM housekeeping h JOIN rooms r ON r.id=h.room_id ORDER BY r.number`); }
async function updateHousekeeping(roomId, data) {
  await run(`UPDATE housekeeping SET status=?,assigned_to=?,inspection_status=?,notes=?,updated_at=CURRENT_TIMESTAMP WHERE room_id=?`, [data.status || 'clean', data.assigned_to || '', data.inspection_status || 'pending', data.notes || '', roomId]);
  if (data.status === 'clean' && data.inspection_status === 'passed') await run("UPDATE rooms SET status='available' WHERE id=?", [roomId]);
  await audit('admin','update_housekeeping','room',roomId,data.status);
}
async function listMaintenance(status) { return status ? q(`SELECT m.*,r.number FROM maintenance m LEFT JOIN rooms r ON r.id=m.room_id WHERE m.status=? ORDER BY m.created_at DESC`, [status]) : q(`SELECT m.*,r.number FROM maintenance m LEFT JOIN rooms r ON r.id=m.room_id ORDER BY m.created_at DESC`); }
async function createMaintenance(data) {
  const saved = await run(`INSERT INTO maintenance(room_id,title,description,priority,status,assigned_to) VALUES(?,?,?,?,?,?)`, [data.room_id || null, data.title, data.description || '', data.priority || 'normal', data.status || 'open', data.assigned_to || '']);
  if (data.room_id && data.status !== 'closed') await run("UPDATE rooms SET status='maintenance' WHERE id=?", [data.room_id]);
  await audit('admin','create_maintenance','maintenance',saved.lastInsertRowid,data.title);
}
async function closeMaintenance(id) {
  await run("UPDATE maintenance SET status='closed',closed_at=CURRENT_TIMESTAMP WHERE id=?", [id]);
  const item = await get('SELECT * FROM maintenance WHERE id=?', [id]);
  if (item && item.room_id) await run("UPDATE rooms SET status='cleaning' WHERE id=?", [item.room_id]);
  await audit('admin','close_maintenance','maintenance',id,'');
}
async function listStaff() { return q('SELECT id,name,username,role,active,created_at FROM staff ORDER BY name'); }
async function createStaff(data) {
  const name = String(data.name || '').trim(); const username = String(data.username || '').trim(); const role = String(data.role || '');
  if (!name || !username || !['admin','reception','housekeeping','accounting'].includes(role)) throw new Error('Valid staff name, username and role are required.');
  await run('INSERT INTO staff(name,username,role,active) VALUES(?,?,?,1)', [name, username, role]);
  await audit('admin','create_staff','staff',username,role);
}
async function setStaffActive(id, active) { await run('UPDATE staff SET active=? WHERE id=?', [active ? 1 : 0, id]); await audit('admin','update_staff','staff',id, active ? 'active' : 'inactive'); }
async function listTemplates() { return q('SELECT * FROM notification_templates ORDER BY name'); }
async function updateTemplate(id, data) { await run('UPDATE notification_templates SET channel=?,subject=?,body=? WHERE id=?', [data.channel, data.subject || '', data.body || '', id]); await audit('admin','update_template','notification_template',id,data.name || ''); }
async function listExportRows(type) {
  if (type === 'reservations') return q(`SELECT r.reference,g.name,g.phone,g.email,r.check_in,r.check_out,r.status,r.total,rm.number FROM reservations r JOIN guests g ON g.id=r.guest_id LEFT JOIN rooms rm ON rm.id=r.room_id ORDER BY r.check_in`);
  if (type === 'guests') return q('SELECT name,phone,email,id_number,address,created_at FROM guests ORDER BY created_at DESC');
  if (type === 'rooms') return listRooms();
  if (type === 'maintenance') return listMaintenance();
  if (type === 'housekeeping') return listHousekeeping();
  return [];
}
async function updateGuest(id, data) { await run('UPDATE guests SET name=?,phone=?,email=?,id_number=?,address=? WHERE id=?', [data.name, data.phone || '', data.email || '', data.id_number || '', data.address || '', id]); await audit('admin','update_guest','guest',id,data.name); }
async function getSetting(key) { const row = await get('SELECT value FROM system_settings WHERE key=?', [key]); return row ? row.value : null; }
async function setSetting(key, value) { await run('INSERT INTO system_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', [key, value]); }
async function listPasskeys() { return q('SELECT id,name,counter,transports,created_at FROM passkeys ORDER BY created_at DESC'); }
async function savePasskey(data) { await run(`INSERT INTO passkeys(id,name,public_key,counter,transports) VALUES(?,?,?,?,?)`, [data.id, data.name || 'Admin passkey', data.publicKey, data.counter || 0, JSON.stringify(data.transports || [])]); }
async function getPasskey(id) { const row = await get('SELECT * FROM passkeys WHERE id=?', [id]); if (row) row.transports = JSON.parse(row.transports || '[]'); return row; }
async function updatePasskeyCounter(id, counter) { await run('UPDATE passkeys SET counter=? WHERE id=?', [counter, id]); }
async function deletePasskey(id) { await run('DELETE FROM passkeys WHERE id=?', [id]); await audit('admin','delete_passkey','passkey',id,''); }
async function reports() {
  return {
    rooms: await q('SELECT status,COUNT(*) AS count FROM rooms GROUP BY status'),
    reservations: await q('SELECT status,COUNT(*) AS count FROM reservations GROUP BY status'),
    occupancy: await get("SELECT COUNT(*) AS occupied FROM rooms WHERE status='occupied'"),
    totalRooms: await get('SELECT COUNT(*) AS count FROM rooms'),
    upcoming: await q("SELECT r.reference,g.name AS guest_name,r.check_in,r.check_out,rm.number FROM reservations r JOIN guests g ON g.id=r.guest_id LEFT JOIN rooms rm ON rm.id=r.room_id WHERE r.status='confirmed' ORDER BY r.check_in LIMIT 10"),
    audit: await q('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 25')
  };
}
async function createSession(token, expiresAt) { await run('INSERT INTO sessions(token,expires_at) VALUES(?,?)', [token, expiresAt]); }
async function getSession(token) { return get('SELECT * FROM sessions WHERE token=?', [token]); }
async function deleteSession(token) { await run('DELETE FROM sessions WHERE token=?', [token]); }
async function deleteAllSessions() { await run('DELETE FROM sessions'); }
async function saveChallenge(challenge, expiresAt) { await run('INSERT INTO webauthn_challenges(challenge,expires_at) VALUES(?,?)', [challenge, expiresAt]); }
async function getValidChallenge() { await run('DELETE FROM webauthn_challenges WHERE expires_at < ?', [Date.now()]); const r = await get('SELECT challenge FROM webauthn_challenges ORDER BY expires_at DESC LIMIT 1'); return r ? r.challenge : null; }
async function deleteChallenge(challenge) { await run('DELETE FROM webauthn_challenges WHERE challenge=?', [challenge]); }

module.exports = { getRoomTypes, listRooms, createRoom, updateRoomStatus, deleteRoom, createReservation, listReservations, updateReservationStatus, listGuests, listHousekeeping, updateHousekeeping, listMaintenance, createMaintenance, closeMaintenance, reports, listStaff, createStaff, setStaffActive, listTemplates, updateTemplate, listExportRows, updateGuest, getSetting, setSetting, listPasskeys, savePasskey, getPasskey, updatePasskeyCounter, deletePasskey, createSession, getSession, deleteSession, deleteAllSessions, saveChallenge, getValidChallenge, deleteChallenge };