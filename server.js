const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const hotelDb = require('./hotel-db');
const {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} = require('@simplewebauthn/server');

const root = __dirname;
const roomsFile = path.join(root, 'rooms.json');
let adminUser = process.env.GODKA_ADMIN_USER || hotelDb.getSetting('admin_username') || '';
if (process.env.GODKA_ADMIN_USER) hotelDb.setSetting('admin_username', process.env.GODKA_ADMIN_USER);
let adminPassword = process.env.GODKA_ADMIN_PASSWORD || '';
const persistedPassword = hotelDb.getSetting('admin_password_hash');
if (persistedPassword) adminPassword = persistedPassword;
const sessions = new Map();
const loginAttempts = new Map();
const loginWindowMs = 15 * 60 * 1000;
const maxLoginAttempts = 5;

if (adminPassword && adminPassword.length < 16) {
  if (!persistedPassword) console.error('GODKA_ADMIN_PASSWORD must contain at least 16 characters.');
}

if (!adminUser || (!persistedPassword && !adminPassword)) {
  console.error('Admin portal setup required: set GODKA_ADMIN_USER and GODKA_ADMIN_PASSWORD before npm start.');
}

if (!fs.existsSync(roomsFile)) fs.writeFileSync(roomsFile, '[]');

function sendJson(response, status, value) {
  response.writeHead(status, {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; frame-src https://www.google.com; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'self'; form-action 'none'"
  });
  response.end(JSON.stringify(value));
}

function readRooms() {
  try {
    const rooms = JSON.parse(fs.readFileSync(roomsFile, 'utf8'));
    return Array.isArray(rooms) ? rooms : [];
  } catch (error) {
    return [];
  }
}

function writeRooms(rooms) {
  fs.writeFileSync(roomsFile, JSON.stringify(rooms, null, 2));
}

function clientIp(request) {
  return request.socket.remoteAddress || 'unknown';
}

function loginAllowed(request) {
  const ip = clientIp(request);
  const record = loginAttempts.get(ip);
  if (!record || Date.now() > record.resetAt) {
    loginAttempts.set(ip, { count: 0, resetAt: Date.now() + loginWindowMs });
    return true;
  }
  return record.count < maxLoginAttempts;
}

function recordFailedLogin(request) {
  const ip = clientIp(request);
  const record = loginAttempts.get(ip) || { count: 0, resetAt: Date.now() + loginWindowMs };
  record.count += 1;
  record.resetAt = Date.now() + loginWindowMs;
  loginAttempts.set(ip, record);
}

function clearFailedLogins(request) {
  loginAttempts.delete(clientIp(request));
}

function parseCookies(request) {
  const cookies = {};
  for (const part of (request.headers.cookie || '').split(';')) {
    const separator = part.indexOf('=');
    if (separator > 0) {
      cookies[part.slice(0, separator).trim()] = decodeURIComponent(part.slice(separator + 1).trim());
    }
  }
  return cookies;
}

function authorized(request) {
  const token = parseCookies(request).godka_admin;
  if (!token) return false;
  const session = sessions.get(token);
  if (!session) return false;
  if (Date.now() > session.expiresAt) {
    sessions.delete(token);
    return false;
  }
  session.expiresAt = Date.now() + 60 * 60 * 1000;
  return true;
}

function safeEqual(left, right) {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  if (leftBuffer.length !== rightBuffer.length) return false;
  return crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('base64');
  const hash = crypto.scryptSync(password, salt, 64).toString('base64');
  return `scrypt$${salt}$${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored.startsWith('scrypt$')) return safeEqual(password, stored);
  const parts = stored.split('$');
  if (parts.length !== 3) return false;
  try {
    const hash = crypto.scryptSync(password, parts[1], 64);
    const storedHash = Buffer.from(parts[2], 'base64');
    return storedHash.length === hash.length && crypto.timingSafeEqual(storedHash, hash);
  } catch (error) {
    return false;
  }
}

if (!persistedPassword && adminPassword) hotelDb.setSetting('admin_password_hash', hashPassword(adminPassword));

function hasValidOrigin(request) {
  if (!request.headers.origin) return true;
  try {
    const origin = new URL(request.headers.origin);
    return origin.host === request.headers.host;
  } catch (error) {
    return false;
  }
}

function requireAdmin(request, response) {
  if (!authorized(request)) {
    sendJson(response, 401, { error: 'Admin sign-in required.' });
    return false;
  }
  if (!hasValidOrigin(request)) {
    sendJson(response, 403, { error: 'Cross-site requests are not allowed.' });
    return false;
  }
  return true;
}

function readJson(request) {
  return new Promise((resolve, reject) => {
    let body = '';
    request.on('data', chunk => {
      body += chunk;
      if (body.length > 3_000_000) {
        reject(new Error('Request too large'));
        request.destroy();
      }
    });
    request.on('end', () => {
      try { resolve(JSON.parse(body || '{}')); } catch (error) { reject(error); }
    });
  });
}

function validPhoto(photo) {
  return typeof photo === 'string' &&
    /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(photo) &&
    photo.length <= 2_800_000;
}

const webAuthnChallenges = new Map();

function requestOrigin(request) {
  if (request.headers.origin) return request.headers.origin;
  const forwardedProto = (request.headers['x-forwarded-proto'] || 'http').split(',')[0].trim();
  return `${forwardedProto}://${request.headers.host || 'localhost'}`;
}

function requestRpId(request) {
  try { return new URL(requestOrigin(request)).hostname; }
  catch (error) { return 'localhost'; }
}

function randomRecoveryCode() {
  return Array.from(crypto.randomBytes(12)).map(value => value.toString(16).padStart(2, '0')).join('');
}

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, 'http://localhost');

  if (request.method === 'GET' && url.pathname === '/health') {
    sendJson(response, 200, { status: 'ok' });
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/admin/login') {
    if (!adminUser) {
      sendJson(response, 503, { error: 'Secure admin credentials are not configured.' });
      return;
    }
    if (!loginAllowed(request)) {
      sendJson(response, 429, { error: 'Too many sign-in attempts. Try again later.' });
      return;
    }
    if (!hasValidOrigin(request)) {
      sendJson(response, 403, { error: 'Cross-site requests are not allowed.' });
      return;
    }
    try {
      const credentials = await readJson(request);
      const usernameValid = typeof credentials.username === 'string' && safeEqual(credentials.username, adminUser);
      const passwordValid = typeof credentials.password === 'string' &&
        verifyPassword(credentials.password, hotelDb.getSetting('admin_password_hash') || adminPassword);
      if (!usernameValid || !passwordValid) {
        recordFailedLogin(request);
        sendJson(response, 401, { error: 'Invalid admin credentials.' });
        return;
      }
      clearFailedLogins(request);
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(token, { expiresAt: Date.now() + 60 * 60 * 1000 });
      const forwardedProto = (request.headers['x-forwarded-proto'] || '').split(',')[0].trim();
      const secure = request.socket.encrypted || forwardedProto === 'https' ? '; Secure' : '';
      response.writeHead(200, {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Set-Cookie': `godka_admin=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600${secure}`,
        'X-Content-Type-Options': 'nosniff'
      });
      response.end(JSON.stringify({ authenticated: true }));
    } catch (error) {
      sendJson(response, 400, { error: 'Invalid sign-in request.' });
    }
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/admin/logout') {
    const token = parseCookies(request).godka_admin;
    if (token) sessions.delete(token);
    if (!hasValidOrigin(request)) {
      sendJson(response, 403, { error: 'Cross-site requests are not allowed.' });
      return;
    }
    response.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store',
      'Set-Cookie': 'godka_admin=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0',
      'X-Content-Type-Options': 'nosniff'
    });
    response.end(JSON.stringify({ authenticated: false }));
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/status') {
    sendJson(response, 200, { authenticated: authorized(request) });
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/admin/password/change') {
    if (!requireAdmin(request, response)) return;
    try {
      const data = await readJson(request);
      if (typeof data.currentPassword !== 'string' || typeof data.newPassword !== 'string') {
        sendJson(response, 400, { error: 'Current and new passwords are required.' });
        return;
      }
      const stored = hotelDb.getSetting('admin_password_hash') || adminPassword;
      if (!verifyPassword(data.currentPassword, stored)) {
        recordFailedLogin(request);
        sendJson(response, 401, { error: 'Current password is incorrect.' });
        return;
      }
      if (data.newPassword.length < 16) {
        sendJson(response, 400, { error: 'New password must contain at least 16 characters.' });
        return;
      }
      hotelDb.setSetting('admin_password_hash', hashPassword(data.newPassword));
      adminPassword = hotelDb.getSetting('admin_password_hash');
      for (const [token, session] of sessions) sessions.delete(token);
      sendJson(response, 200, { changed: true, signedOut: true });
    } catch (error) {
      sendJson(response, 400, { error: 'Password could not be changed.' });
    }
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/admin/recovery/generate') {
    if (!requireAdmin(request, response)) return;
    const code = randomRecoveryCode();
    hotelDb.setSetting('admin_recovery_hash', hashPassword(code));
    sendJson(response, 200, { code, warning: 'Save this code now. It can only be used once.' });
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/admin/recovery/reset') {
    if (!loginAllowed(request)) {
      sendJson(response, 429, { error: 'Too many recovery attempts. Try again later.' });
      return;
    }
    if (!hasValidOrigin(request)) {
      sendJson(response, 403, { error: 'Cross-site requests are not allowed.' });
      return;
    }
    try {
      const data = await readJson(request);
      if (!adminUser || data.username !== adminUser) {
        recordFailedLogin(request);
        sendJson(response, 401, { error: 'Recovery details are invalid.' });
        return;
      }
      const recoveryHash = hotelDb.getSetting('admin_recovery_hash');
      if (!recoveryHash || typeof data.code !== 'string' || !verifyPassword(data.code.trim(), recoveryHash)) {
        recordFailedLogin(request);
        sendJson(response, 401, { error: 'Recovery code is invalid.' });
        return;
      }
      if (typeof data.newPassword !== 'string' || data.newPassword.length < 16) {
        sendJson(response, 400, { error: 'New password must contain at least 16 characters.' });
        return;
      }
      hotelDb.setSetting('admin_password_hash', hashPassword(data.newPassword));
      hotelDb.setSetting('admin_recovery_hash', '');
      adminPassword = hotelDb.getSetting('admin_password_hash');
      for (const [token, session] of sessions) sessions.delete(token);
      clearFailedLogins(request);
      sendJson(response, 200, { reset: true });
    } catch (error) {
      sendJson(response, 400, { error: 'Password could not be recovered.' });
    }
    return;
  }

    if (request.method === 'GET' && url.pathname === '/api/admin/passkeys') {
      if (!requireAdmin(request, response)) return;
      sendJson(response, 200, hotelDb.listPasskeys());
      return;
    }

    if (request.method === 'POST' && url.pathname === '/api/admin/passkeys/options') {
      if (!requireAdmin(request, response)) return;
      try {
        const rpID = requestRpId(request);
        const options = await generateRegistrationOptions({
          rpName: 'Godka Hotel',
          rpID,
          userID: new TextEncoder().encode(adminUser),
          userName: adminUser,
          userDisplayName: 'Hotel Admin',
          attestationType: 'none',
          authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
          supportedAlgorithmIDs: [-7, -257]
        });
        webAuthnChallenges.set(options.challenge, { challenge: options.challenge, expiresAt: Date.now() + 10 * 60 * 1000 });
        sendJson(response, 200, options);
      } catch (error) {
        sendJson(response, 500, { error: 'Passkey registration could not be started.' });
      }
      return;
    }

    if (request.method === 'POST' && url.pathname === '/api/admin/passkeys/verify') {
      if (!requireAdmin(request, response)) return;
      try {
        const credential = await readJson(request);
        const pending = webAuthnChallenges.get(credential.clientExtensionResults?.challenge || credential.challenge);
        let challenge = pending ? pending.challenge : null;
        if (!challenge) {
          for (const [value, entry] of webAuthnChallenges) {
            if (Date.now() <= entry.expiresAt) challenge = value;
          }
        }
        if (!challenge) {
          sendJson(response, 400, { error: 'Passkey registration session expired.' });
          return;
        }
        const verification = await verifyRegistrationResponse({
          response: credential,
          expectedChallenge: challenge,
          expectedOrigin: requestOrigin(request),
          expectedRPID: requestRpId(request),
          requireUserVerification: false
        });
        if (!verification.verified || !verification.registrationInfo) {
          sendJson(response, 400, { error: 'Passkey registration failed.' });
          return;
        }
        const info = verification.registrationInfo;
        const credentialInfo = info.credential || info;
        const publicKey = credentialInfo.publicKey;
        hotelDb.savePasskey({
          id: credential.id,
          name: credential.name || 'Admin passkey',
          publicKey: Buffer.from(publicKey).toString('base64'),
          counter: credentialInfo.counter || 0,
          transports: credentialInfo.transports || credential.response?.transports || []
        });
        webAuthnChallenges.delete(challenge);
        sendJson(response, 201, { registered: true });
      } catch (error) {
        sendJson(response, 400, { error: 'Passkey registration failed.' });
      }
      return;
    }

    if (request.method === 'DELETE' && /^\/api\/admin\/passkeys\/[^/]+$/.test(url.pathname)) {
      if (!requireAdmin(request, response)) return;
      hotelDb.deletePasskey(decodeURIComponent(url.pathname.split('/').pop()));
      sendJson(response, 200, { removed: true });
      return;
    }

    if (request.method === 'POST' && url.pathname === '/api/admin/passkeys/auth-options') {
      try {
        const rpID = requestRpId(request);
        const options = await generateAuthenticationOptions({
          rpID,
          userVerification: 'preferred',
          allowCredentials: hotelDb.listPasskeys().map(item => ({
            id: item.id,
            transports: (typeof item.transports === 'string' ? JSON.parse(item.transports || '[]') : item.transports)
          }))
        });
        webAuthnChallenges.set(options.challenge, { challenge: options.challenge, expiresAt: Date.now() + 10 * 60 * 1000 });
        sendJson(response, 200, options);
      } catch (error) {
        sendJson(response, 500, { error: 'Passkey sign-in could not be started.' });
      }
      return;
    }

    if (request.method === 'POST' && url.pathname === '/api/admin/passkeys/auth-verify') {
      if (!loginAllowed(request)) {
        sendJson(response, 429, { error: 'Too many sign-in attempts. Try again later.' });
        return;
      }
      try {
        const responseCredential = await readJson(request);
        let challenge = null;
        for (const [value, entry] of webAuthnChallenges) {
          if (Date.now() <= entry.expiresAt) challenge = value;
        }
        if (!challenge) {
          sendJson(response, 400, { error: 'Passkey sign-in session expired.' });
          return;
        }
        const credential = hotelDb.getPasskey(responseCredential.id);
        if (!credential) {
          sendJson(response, 401, { error: 'Passkey is not registered.' });
          return;
        }
        const verification = await verifyAuthenticationResponse({
          response: responseCredential,
          expectedChallenge: challenge,
          expectedOrigin: requestOrigin(request),
          expectedRPID: requestRpId(request),
          credential: {
            id: credential.id,
            publicKey: Buffer.from(credential.public_key, 'base64'),
            counter: credential.counter,
            transports: credential.transports
          },
          requireUserVerification: false
        });
        if (!verification.verified) {
          recordFailedLogin(request);
          sendJson(response, 401, { error: 'Passkey sign-in failed.' });
          return;
        }
        hotelDb.updatePasskeyCounter(credential.id, verification.authenticationInfo.newCounter);
        webAuthnChallenges.delete(challenge);
        clearFailedLogins(request);
        const token = crypto.randomBytes(32).toString('hex');
        sessions.set(token, { expiresAt: Date.now() + 60 * 60 * 1000 });
        const secure = request.socket.encrypted ? '; Secure' : '';
        response.writeHead(200, {
          'Content-Type': 'application/json',
          'Cache-Control': 'no-store',
          'Set-Cookie': `godka_admin=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600${secure}`,
          'X-Content-Type-Options': 'nosniff'
        });
        response.end(JSON.stringify({ authenticated: true }));
      } catch (error) {
        recordFailedLogin(request);
        sendJson(response, 401, { error: 'Passkey sign-in failed.' });
      }
      return;
    }

  if (request.method === 'GET' && url.pathname === '/api/rooms') {
    sendJson(response, 200, hotelDb.listRooms());
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/room-types') {
    sendJson(response, 200, hotelDb.getRoomTypes());
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/dashboard') {
    if (!requireAdmin(request, response)) return;
    sendJson(response, 200, hotelDb.reports());
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/public/reservations') {
    try {
      const data = await readJson(request);
      if (!data.guest_name || !data.check_in || !data.check_out) {
        sendJson(response, 400, { error: 'Guest name and stay dates are required.' });
        return;
      }
      if (data.check_out <= data.check_in) {
        sendJson(response, 400, { error: 'Check-out must be after check-in.' });
        return;
      }
      data.status = 'confirmed';
      data.source = 'website';
      const id = hotelDb.createReservation(data);
      const reservation = hotelDb.listReservations().find(item => item.id === id);
      sendJson(response, 201, { reference: reservation.reference, status: reservation.status });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/reservations') {
    if (!requireAdmin(request, response)) return;
    sendJson(response, 200, hotelDb.listReservations(url.searchParams.get('status') || null));
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/admin/reservations') {
    if (!requireAdmin(request, response)) return;
    try {
      const data = await readJson(request);
      if (!data.guest_name || !data.check_in || !data.check_out) {
        sendJson(response, 400, { error: 'Guest name and stay dates are required.' });
        return;
      }
      if (data.check_out <= data.check_in) {
        sendJson(response, 400, { error: 'Check-out must be after check-in.' });
        return;
      }
      const id = hotelDb.createReservation(data);
      sendJson(response, 201, { id, reservation: hotelDb.listReservations().find(item => item.id === id) });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'PATCH' && /^\/api\/admin\/reservations\/\d+\/status$/.test(url.pathname)) {
    if (!requireAdmin(request, response)) return;
    try {
      const id = Number(url.pathname.split('/')[4]);
      const data = await readJson(request);
      hotelDb.updateReservationStatus(id, data.status);
      sendJson(response, 200, { updated: true });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/guests') {
    if (!requireAdmin(request, response)) return;
    sendJson(response, 200, hotelDb.listGuests());
    return;
  }

  if (request.method === 'PATCH' && /^\/api\/admin\/guests\/\d+$/.test(url.pathname)) {
    if (!requireAdmin(request, response)) return;
    try {
      const id = Number(url.pathname.split('/').pop());
      hotelDb.updateGuest(id, await readJson(request));
      sendJson(response, 200, { updated: true });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/staff') {
    if (!requireAdmin(request, response)) return;
    sendJson(response, 200, hotelDb.listStaff());
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/admin/staff') {
    if (!requireAdmin(request, response)) return;
    try {
      hotelDb.createStaff(await readJson(request));
      sendJson(response, 201, { created: true });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'PATCH' && /^\/api\/admin\/staff\/\d+$/.test(url.pathname)) {
    if (!requireAdmin(request, response)) return;
    try {
      const id = Number(url.pathname.split('/').pop());
      const data = await readJson(request);
      hotelDb.setStaffActive(id, data.active !== false);
      sendJson(response, 200, { updated: true });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/templates') {
    if (!requireAdmin(request, response)) return;
    sendJson(response, 200, hotelDb.listTemplates());
    return;
  }

  if (request.method === 'PATCH' && /^\/api\/admin\/templates\/\d+$/.test(url.pathname)) {
    if (!requireAdmin(request, response)) return;
    try {
      const id = Number(url.pathname.split('/').pop());
      hotelDb.updateTemplate(id, await readJson(request));
      sendJson(response, 200, { updated: true });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'GET' && /^\/api\/admin\/export\/(reservations|guests|rooms|maintenance|housekeeping)$/.test(url.pathname)) {
    if (!requireAdmin(request, response)) return;
    const type = url.pathname.split('/').pop();
    const rows = hotelDb.listExportRows(type);
    const keys = rows.length ? Object.keys(rows[0]) : ['No data'];
    const escapeCsv = value => '"' + String(value == null ? '' : value).replace(/"/g,'""') + '"';
    const csv = [keys.map(escapeCsv).join(','), ...rows.map(row => keys.map(key => escapeCsv(row[key])).join(','))].join('\r\n');
    response.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="${type}.csv"`,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    });
    response.end(csv);
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/backup') {
    if (!requireAdmin(request, response)) return;
    const databasePath = path.join(root, 'godka-hotel.sqlite');
    try {
      const backupDb = require('better-sqlite3')(databasePath);
      backupDb.pragma('wal_checkpoint(PASSIVE)');
      backupDb.close();
    } catch (error) {}
    fs.copyFile(databasePath, databasePath + '.download', error => {
      if (error) {
        sendJson(response, 500, { error: 'Backup could not be created.' });
        return;
      }
      response.download = false;
      fs.readFile(databasePath + '.download', (readError, content) => {
        fs.unlink(databasePath + '.download', () => {});
        if (readError) {
          sendJson(response, 500, { error: 'Backup could not be read.' });
          return;
        }
        response.writeHead(200, {
          'Content-Type': 'application/vnd.sqlite3',
          'Content-Disposition': 'attachment; filename="godka-hotel-backup.sqlite"',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff'
        });
        response.end(content);
      });
    });
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/housekeeping') {
    if (!requireAdmin(request, response)) return;
    sendJson(response, 200, hotelDb.listHousekeeping());
    return;
  }

  if (request.method === 'PATCH' && /^\/api\/admin\/housekeeping\/\d+$/.test(url.pathname)) {
    if (!requireAdmin(request, response)) return;
    try {
      const roomId = Number(url.pathname.split('/').pop());
      hotelDb.updateHousekeeping(roomId, await readJson(request));
      sendJson(response, 200, { updated: true });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/admin/maintenance') {
    if (!requireAdmin(request, response)) return;
    sendJson(response, 200, hotelDb.listMaintenance(url.searchParams.get('status')));
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/admin/maintenance') {
    if (!requireAdmin(request, response)) return;
    try {
      const data = await readJson(request);
      if (!data.title) throw new Error('Maintenance title is required.');
      hotelDb.createMaintenance(data);
      sendJson(response, 201, { created: true });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'PATCH' && /^\/api\/admin\/maintenance\/\d+\/close$/.test(url.pathname)) {
    if (!requireAdmin(request, response)) return;
    const id = Number(url.pathname.split('/')[4]);
    hotelDb.closeMaintenance(id);
    sendJson(response, 200, { closed: true });
    return;
  }

  if ((request.method === 'POST' || request.method === 'PATCH' || request.method === 'DELETE') && url.pathname.startsWith('/api/rooms')) {
    if (!requireAdmin(request, response)) return;
  }

  if (request.method === 'PATCH' && /^\/api\/rooms\/\d+\/status$/.test(url.pathname)) {
    try {
      const id = Number(url.pathname.split('/')[3]);
      const data = await readJson(request);
      if (!['available','reserved','occupied','cleaning','maintenance','out_of_service'].includes(data.status)) {
        sendJson(response, 400, { error: 'Invalid room status.' });
        return;
      }
      const room = hotelDb.updateRoomStatus(id, data.status, data.notes);
      sendJson(response, 200, room);
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (request.method === 'POST' && url.pathname === '/api/rooms') {
    try {
      const room = await readJson(request);
      const saved = hotelDb.createRoom({
        number: String(room.number || room.name || '').trim(),
        room_type_id: Number(room.room_type_id),
        floor: room.floor || '',
        status: room.status || 'available',
        notes: room.description || room.notes || ''
      });
      sendJson(response, 201, saved);
    } catch (error) {
      sendJson(response, 400, { error: error.message || 'Invalid request.' });
    }
    return;
  }

  if (request.method === 'DELETE' && /^\/api\/rooms\/[^/]+$/.test(url.pathname)) {
    const id = decodeURIComponent(url.pathname.split('/').pop());
    try {
      hotelDb.deleteRoom(Number(id));
      sendJson(response, 200, { removed: true });
    } catch (error) {
      sendJson(response, 400, { error: error.message });
    }
    return;
  }

  if (!['GET', 'HEAD'].includes(request.method)) {
    sendJson(response, 405, { error: 'Method not allowed.' });
    return;
  }

  // Only the website page and the images beside it are public.
  let requested;
  try {
    requested = url.pathname === '/' ? 'godka.html' : decodeURIComponent(url.pathname.slice(1));
  } catch (error) {
    requested = '';
  }
  const isImage = /^[^/\\\0]+\.(webp|jpe?g|png)$/i.test(requested);
  if (requested !== 'godka.html' && !isImage) {
    response.writeHead(404);
    response.end('Not found');
    return;
  }
  const file = path.join(root, requested);
  fs.readFile(file, (error, content) => {
    if (error) {
      response.writeHead(404);
      response.end('Not found');
      return;
    }
    const ext = path.extname(file).toLowerCase();
    const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.webp': 'image/webp', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png' };
    response.writeHead(200, {
      'Content-Type': types[ext] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; frame-src https://www.google.com; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'self'; form-action 'none'"
    });
    response.end(content);
  });
});

const port = Number(process.env.PORT) || 3000;
server.listen(port, '0.0.0.0', () => {
  console.log(`Godka site running on http://localhost:${port}`);
  console.log(adminUser && (persistedPassword || adminPassword)
    ? 'Admin credentials are configured.'
    : 'WARNING: Admin credentials are not configured.');
});