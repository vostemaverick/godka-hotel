const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'godka-hotel.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS staff (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    role TEXT NOT NULL CHECK(role IN ('admin','reception','housekeeping','accounting')),
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS room_types (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    base_rate INTEGER NOT NULL,
    max_guests INTEGER NOT NULL DEFAULT 2,
    amenities TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1
  );
  CREATE TABLE IF NOT EXISTS rooms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    number TEXT NOT NULL UNIQUE,
    room_type_id INTEGER NOT NULL,
    floor TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'available',
    notes TEXT NOT NULL DEFAULT '',
    FOREIGN KEY(room_type_id) REFERENCES room_types(id)
  );
  CREATE TABLE IF NOT EXISTS guests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    phone TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    id_number TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS reservations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reference TEXT NOT NULL UNIQUE,
    guest_id INTEGER NOT NULL,
    room_id INTEGER,
    check_in TEXT NOT NULL,
    check_out TEXT NOT NULL,
    adults INTEGER NOT NULL DEFAULT 1,
    children INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'confirmed',
    source TEXT NOT NULL DEFAULT 'direct',
    notes TEXT NOT NULL DEFAULT '',
    total INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(guest_id) REFERENCES guests(id),
    FOREIGN KEY(room_id) REFERENCES rooms(id)
  );
  CREATE TABLE IF NOT EXISTS folios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reservation_id INTEGER NOT NULL UNIQUE,
    balance INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    closed_at TEXT,
    FOREIGN KEY(reservation_id) REFERENCES reservations(id)
  );
  CREATE TABLE IF NOT EXISTS folio_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folio_id INTEGER NOT NULL,
    entry_type TEXT NOT NULL CHECK(entry_type IN ('charge','payment','refund','adjustment')),
    description TEXT NOT NULL,
    amount INTEGER NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(folio_id) REFERENCES folios(id)
  );
  CREATE TABLE IF NOT EXISTS payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reservation_id INTEGER,
    folio_id INTEGER,
    provider TEXT NOT NULL DEFAULT 'cash',
    method TEXT NOT NULL,
    amount INTEGER NOT NULL,
    currency TEXT NOT NULL DEFAULT 'KES',
    status TEXT NOT NULL DEFAULT 'completed',
    reference TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(reservation_id) REFERENCES reservations(id),
    FOREIGN KEY(folio_id) REFERENCES folios(id)
  );
  CREATE TABLE IF NOT EXISTS housekeeping (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room_id INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'clean',
    assigned_to TEXT NOT NULL DEFAULT '',
    inspection_status TEXT NOT NULL DEFAULT 'pending',
    notes TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(room_id) REFERENCES rooms(id)
  );
  CREATE TABLE IF NOT EXISTS maintenance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    room_id INTEGER,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL DEFAULT 'normal',
    status TEXT NOT NULL DEFAULT 'open',
    assigned_to TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    closed_at TEXT,
    FOREIGN KEY(room_id) REFERENCES rooms(id)
  );
  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity TEXT NOT NULL DEFAULT '',
    entity_id TEXT NOT NULL DEFAULT '',
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS notification_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    channel TEXT NOT NULL CHECK(channel IN ('whatsapp','sms','email')),
    subject TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT ''
  );
  CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT 'Admin passkey',
    public_key TEXT NOT NULL,
    counter INTEGER NOT NULL DEFAULT 0,
    transports TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);

const countTypes = db.prepare('SELECT COUNT(*) AS count FROM room_types').get();
if (countTypes.count === 0) {
  const insertType = db.prepare('INSERT INTO room_types(name,base_rate,max_guests,amenities) VALUES(?,?,?,?)');
  insertType.run('Single room', 2000, 1, 'Private bathroom, desk');
  insertType.run('Double room', 3000, 2, 'Private bathroom, larger bed');
  insertType.run('Family room', 4500, 5, 'Family beds, private bathroom');
}

const templateCount = db.prepare('SELECT COUNT(*) AS count FROM notification_templates').get();
if (templateCount.count === 0) {
  const insertTemplate = db.prepare('INSERT INTO notification_templates(name,channel,subject,body) VALUES(?,?,?,?)');
  insertTemplate.run('Booking confirmation', 'whatsapp', '', 'Hello {guest_name}, your reservation {reference} is confirmed for {check_in} to {check_out}.');
  insertTemplate.run('Pre-arrival reminder', 'sms', '', 'Reminder: {guest_name}, your stay at Godka Hotel starts on {check_in}.');
  insertTemplate.run('Check-out review', 'email', 'Thank you for staying at Godka Hotel', 'Dear {guest_name}, thank you for staying with us. We would welcome your feedback.');
}

function audit(actor, action, entity, entityId, details) {
  db.prepare('INSERT INTO audit_logs(actor,action,entity,entity_id,details) VALUES(?,?,?,?,?)')
    .run(actor, action, entity, String(entityId || ''), details || '');
}

function rows(sql, params = []) {
  return db.prepare(sql).all(...params);
}

function getRoomTypes() {
  return rows('SELECT * FROM room_types WHERE active=1 ORDER BY base_rate');
}

function listRooms() {
  return rows(`
    SELECT r.*, rt.name AS room_type, rt.base_rate, rt.max_guests
    FROM rooms r JOIN room_types rt ON rt.id=r.room_type_id
    ORDER BY r.number
  `);
}

function createRoom(data) {
  const saved = db.prepare(`
    INSERT INTO rooms(number,room_type_id,floor,status,notes)
    VALUES(?,?,?,?,?)
  `).run(data.number, data.room_type_id, data.floor || '', data.status || 'available', data.notes || '');
  db.prepare('INSERT INTO housekeeping(room_id,status) VALUES(?,?)').run(saved.lastInsertRowid, 'clean');
  audit('admin', 'create_room', 'room', saved.lastInsertRowid, data.number);
  return db.prepare('SELECT * FROM rooms WHERE id=?').get(saved.lastInsertRowid);
}

function updateRoomStatus(id, status, notes) {
  db.prepare('UPDATE rooms SET status=?,notes=? WHERE id=?').run(status, notes || '', id);
  audit('admin', 'update_room_status', 'room', id, status);
  return db.prepare('SELECT * FROM rooms WHERE id=?').get(id);
}

function deleteRoom(id) {
  const inUse = db.prepare("SELECT id FROM reservations WHERE room_id=? AND status NOT IN ('cancelled','checked_out')").get(id);
  if (inUse) throw new Error('Cannot delete a room that has an active reservation.');
  db.prepare('DELETE FROM housekeeping WHERE room_id=?').run(id);
  db.prepare('DELETE FROM maintenance WHERE room_id=?').run(id);
  db.prepare('DELETE FROM rooms WHERE id=?').run(id);
  audit('admin', 'delete_room', 'room', id, '');
}

function createReservation(data) {
  const transaction = db.transaction(() => {
    const guest = db.prepare(`
      INSERT INTO guests(name,phone,email,id_number,address)
      VALUES(?,?,?,?,?)
    `).run(data.guest_name, data.phone || '', data.email || '', data.id_number || '', data.address || '');

    const nightCount = Math.max(1, Math.round((new Date(data.check_out) - new Date(data.check_in)) / 86400000));
    const room = data.room_id ? db.prepare('SELECT r.*,rt.base_rate FROM rooms r JOIN room_types rt ON rt.id=r.room_type_id WHERE r.id=?').get(data.room_id) : null;
    const total = (room ? room.base_rate : Number(data.room_rate || 0)) * nightCount;
    const reference = 'GH-' + Date.now().toString(36).toUpperCase();

    const conflict = data.room_id ? db.prepare(`
      SELECT id FROM reservations
      WHERE room_id=? AND status NOT IN ('cancelled','checked_out')
      AND check_in < ? AND check_out > ?
    `).get(data.room_id, data.check_out, data.check_in) : null;
    if (conflict) throw new Error('The room is already reserved for those dates.');

    const reservation = db.prepare(`
      INSERT INTO reservations(reference,guest_id,room_id,check_in,check_out,adults,children,status,source,notes,total)
      VALUES(?,?,?,?,?,?,?,?,?,?,?)
    `).run(reference, guest.lastInsertRowid, data.room_id || null, data.check_in, data.check_out,
      data.adults || 1, data.children || 0, data.status || 'confirmed', data.source || 'direct', data.notes || '', total);
    db.prepare('INSERT INTO folios(reservation_id,balance) VALUES(?,?)').run(reservation.lastInsertRowid, total);
    db.prepare(`
      INSERT INTO folio_entries(folio_id,entry_type,description,amount)
      SELECT id,'charge','Room charges',? FROM folios WHERE reservation_id=?
    `).run(total, reservation.lastInsertRowid);
    if (data.room_id) db.prepare("UPDATE rooms SET status='reserved' WHERE id=?").run(data.room_id);
    audit('admin', 'create_reservation', 'reservation', reservation.lastInsertRowid, reference);
    return reservation.lastInsertRowid;
  });
  return transaction();
}

function listReservations(status) {
  const sql = status
    ? `SELECT r.*,g.id AS guest_id,g.name AS guest_name,g.phone,g.email,g.id_number,g.address,rm.number AS room_number
       FROM reservations r JOIN guests g ON g.id=r.guest_id LEFT JOIN rooms rm ON rm.id=r.room_id
       WHERE r.status=? ORDER BY r.check_in`
    : `SELECT r.*,g.id AS guest_id,g.name AS guest_name,g.phone,g.email,g.id_number,g.address,rm.number AS room_number
       FROM reservations r JOIN guests g ON g.id=r.guest_id LEFT JOIN rooms rm ON rm.id=r.room_id
       ORDER BY r.check_in DESC`;
  return status ? rows(sql, [status]) : rows(sql);
}

function updateReservationStatus(id, status) {
  const reservation = db.prepare('SELECT * FROM reservations WHERE id=?').get(id);
  if (!reservation) throw new Error('Reservation not found.');
  db.prepare('UPDATE reservations SET status=? WHERE id=?').run(status, id);
  if (status === 'checked_in' && reservation.room_id) db.prepare("UPDATE rooms SET status='occupied' WHERE id=?").run(reservation.room_id);
  if (status === 'checked_out' && reservation.room_id) {
    db.prepare("UPDATE rooms SET status='cleaning' WHERE id=?").run(reservation.room_id);
    db.prepare("UPDATE housekeeping SET status='dirty' WHERE room_id=?").run(reservation.room_id);
  }
  if (status === 'cancelled' && reservation.room_id) db.prepare("UPDATE rooms SET status='available' WHERE id=?").run(reservation.room_id);
  audit('admin', 'update_reservation_status', 'reservation', id, status);
}

function listGuests() {
  return rows('SELECT * FROM guests ORDER BY created_at DESC');
}

function listFolios() {
  return rows(`
    SELECT f.*,r.reference,g.name AS guest_name,r.status AS reservation_status,
      COALESCE((SELECT SUM(CASE WHEN entry_type IN ('payment','refund') THEN CASE WHEN entry_type='payment' THEN -amount ELSE amount END ELSE amount END) FROM folio_entries WHERE folio_id=f.id),0) AS calculated_balance
    FROM folios f JOIN reservations r ON r.id=f.reservation_id JOIN guests g ON g.id=r.guest_id
    ORDER BY f.id DESC
  `);
}

function addPayment(reservationId, data) {
  const reservation = db.prepare('SELECT * FROM reservations WHERE id=?').get(reservationId);
  if (!reservation) throw new Error('Reservation not found.');
  if (data.provider === 'card' && data.status !== 'placeholder') throw new Error('Card gateway is not configured.');
  const folio = db.prepare('SELECT * FROM folios WHERE reservation_id=?').get(reservationId);
  const amount = Number(data.amount);
  if (!Number.isInteger(amount) || amount < 1) throw new Error('Payment amount is invalid.');
  const recordedStatus = data.provider === 'card' ? 'pending_gateway' : (data.status || 'completed');
  db.prepare(`
    INSERT INTO payments(reservation_id,folio_id,provider,method,amount,currency,status,reference)
    VALUES(?,?,?,?,?,?,?,?)
  `).run(reservationId, folio ? folio.id : null, data.provider || 'cash', data.method || 'cash', amount,
    data.currency || 'KES', recordedStatus, data.reference || '');
  if (folio && data.provider !== 'card') {
    db.prepare(`INSERT INTO folio_entries(folio_id,entry_type,description,amount) VALUES(?, 'payment', ?, ?)`)
      .run(folio.id, `${data.provider || 'cash'} payment`, amount);
    db.prepare('UPDATE folios SET balance=balance-? WHERE id=?').run(amount, folio.id);
  }
  audit('admin', 'record_payment', 'reservation', reservationId, `${amount} ${data.currency || 'KES'}`);
}

function listHousekeeping() {
  return rows(`
    SELECT h.*,r.number,r.status AS room_status
    FROM housekeeping h JOIN rooms r ON r.id=h.room_id ORDER BY r.number
  `);
}

function updateHousekeeping(roomId, data) {
  db.prepare(`
    UPDATE housekeeping SET status=?,assigned_to=?,inspection_status=?,notes=?,updated_at=CURRENT_TIMESTAMP
    WHERE room_id=?
  `).run(data.status || 'clean', data.assigned_to || '', data.inspection_status || 'pending', data.notes || '', roomId);
  if (data.status === 'clean' && data.inspection_status === 'passed') db.prepare("UPDATE rooms SET status='available' WHERE id=?").run(roomId);
  audit('admin', 'update_housekeeping', 'room', roomId, data.status);
}

function listMaintenance(status) {
  return status
    ? rows(`SELECT m.*,r.number FROM maintenance m LEFT JOIN rooms r ON r.id=m.room_id WHERE m.status=? ORDER BY m.created_at DESC`, [status])
    : rows(`SELECT m.*,r.number FROM maintenance m LEFT JOIN rooms r ON r.id=m.room_id ORDER BY m.created_at DESC`);
}

function createMaintenance(data) {
  const saved = db.prepare(`
    INSERT INTO maintenance(room_id,title,description,priority,status,assigned_to)
    VALUES(?,?,?,?,?,?)
  `).run(data.room_id || null, data.title, data.description || '', data.priority || 'normal', data.status || 'open', data.assigned_to || '');
  if (data.room_id && data.status !== 'closed') db.prepare("UPDATE rooms SET status='maintenance' WHERE id=?").run(data.room_id);
  audit('admin', 'create_maintenance', 'maintenance', saved.lastInsertRowid, data.title);
}

function closeMaintenance(id) {
  db.prepare("UPDATE maintenance SET status='closed',closed_at=CURRENT_TIMESTAMP WHERE id=?").run(id);
  const item = db.prepare('SELECT * FROM maintenance WHERE id=?').get(id);
  if (item && item.room_id) db.prepare("UPDATE rooms SET status='cleaning' WHERE id=?").run(item.room_id);
  audit('admin', 'close_maintenance', 'maintenance', id, '');
}

function listStaff() {
  return rows('SELECT id,name,username,role,active,created_at FROM staff ORDER BY name');
}

function createStaff(data) {
  const name = String(data.name || '').trim();
  const username = String(data.username || '').trim();
  const role = String(data.role || '');
  if (!name || !username || !['admin','reception','housekeeping','accounting'].includes(role)) {
    throw new Error('Valid staff name, username and role are required.');
  }
  db.prepare('INSERT INTO staff(name,username,role,active) VALUES(?,?,?,1)').run(name, username, role);
  audit('admin', 'create_staff', 'staff', username, role);
}

function setStaffActive(id, active) {
  db.prepare('UPDATE staff SET active=? WHERE id=?').run(active ? 1 : 0, id);
  audit('admin', 'update_staff', 'staff', id, active ? 'active' : 'inactive');
}

function listTemplates() {
  return rows('SELECT * FROM notification_templates ORDER BY name');
}

function updateTemplate(id, data) {
  db.prepare('UPDATE notification_templates SET channel=?,subject=?,body=? WHERE id=?')
    .run(data.channel, data.subject || '', data.body || '', id);
  audit('admin', 'update_template', 'notification_template', id, data.name || '');
}

function listExportRows(type) {
  if (type === 'reservations') {
    return rows(`SELECT r.reference,g.name,g.phone,g.email,r.check_in,r.check_out,r.status,r.total,rm.number
      FROM reservations r JOIN guests g ON g.id=r.guest_id LEFT JOIN rooms rm ON rm.id=r.room_id ORDER BY r.check_in`);
  }
  if (type === 'guests') {
    return rows('SELECT name,phone,email,id_number,address,created_at FROM guests ORDER BY created_at DESC');
  }
  if (type === 'rooms') return listRooms();
  if (type === 'maintenance') return listMaintenance();
  if (type === 'housekeeping') return listHousekeeping();
  return [];
}

function updateGuest(id, data) {
  db.prepare('UPDATE guests SET name=?,phone=?,email=?,id_number=?,address=? WHERE id=?')
    .run(data.name, data.phone || '', data.email || '', data.id_number || '', data.address || '', id);
  audit('admin', 'update_guest', 'guest', id, data.name);
}

function getSetting(key) {
  const row = db.prepare('SELECT value FROM system_settings WHERE key=?').get(key);
  return row ? row.value : null;
}

function setSetting(key, value) {
  db.prepare('INSERT INTO system_settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(key, value);
}

function listPasskeys() {
  return rows('SELECT id,name,counter,transports,created_at FROM passkeys ORDER BY created_at DESC');
}

function savePasskey(data) {
  db.prepare(`
    INSERT INTO passkeys(id,name,public_key,counter,transports)
    VALUES(?,?,?,?,?)
  `).run(data.id, data.name || 'Admin passkey', data.publicKey, data.counter || 0, JSON.stringify(data.transports || []));
}

function getPasskey(id) {
  const row = db.prepare('SELECT * FROM passkeys WHERE id=?').get(id);
  if (row) row.transports = JSON.parse(row.transports || '[]');
  return row;
}

function updatePasskeyCounter(id, counter) {
  db.prepare('UPDATE passkeys SET counter=? WHERE id=?').run(counter, id);
}

function deletePasskey(id) {
  db.prepare('DELETE FROM passkeys WHERE id=?').run(id);
  audit('admin', 'delete_passkey', 'passkey', id, '');
}

function reports() {
  return {
    rooms: db.prepare('SELECT status,COUNT(*) AS count FROM rooms GROUP BY status').all(),
    reservations: db.prepare('SELECT status,COUNT(*) AS count FROM reservations GROUP BY status').all(),
    occupancy: db.prepare("SELECT COUNT(*) AS occupied FROM rooms WHERE status='occupied'").get(),
    totalRooms: db.prepare('SELECT COUNT(*) AS count FROM rooms').get(),
    upcoming: db.prepare("SELECT r.reference,g.name AS guest_name,r.check_in,r.check_out,rm.number FROM reservations r JOIN guests g ON g.id=r.guest_id LEFT JOIN rooms rm ON rm.id=r.room_id WHERE r.status='confirmed' ORDER BY r.check_in LIMIT 10").all(),
    audit: db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 25').all()
  };
}

module.exports = {
  getRoomTypes, listRooms, createRoom, updateRoomStatus, deleteRoom,
  createReservation, listReservations, updateReservationStatus,
  listGuests,
  listHousekeeping, updateHousekeeping,
  listMaintenance, createMaintenance, closeMaintenance, reports
  ,listStaff, createStaff, setStaffActive, listTemplates, updateTemplate, listExportRows, updateGuest
  ,getSetting,setSetting,listPasskeys,savePasskey,getPasskey,updatePasskeyCounter,deletePasskey
};
