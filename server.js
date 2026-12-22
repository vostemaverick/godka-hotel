const http = require('http');
const fs = require('fs');
const path = require('path');

const root = __dirname;
const roomsFile = path.join(root, 'rooms.json');
const ownerUser = process.env.GODKA_OWNER_USER || '';
const ownerPassword = process.env.GODKA_OWNER_PASSWORD || '';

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

function authorized(request, response) {
  if (!ownerUser || !ownerPassword) {
    sendJson(response, 503, { error: 'Owner credentials are not configured on the server.' });
    return false;
  }
  const header = request.headers.authorization || '';
  const match = /^Basic ([A-Za-z0-9+/=]+)$/i.exec(header);
  if (!match) {
    response.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Godka owner", charset="UTF-8"', 'Cache-Control': 'no-store' });
    response.end('Authentication required');
    return false;
  }
  const credentials = Buffer.from(match[1], 'base64').toString('utf8');
  const separator = credentials.indexOf(':');
  if (separator < 0) {
    sendJson(response, 401, { error: 'Authentication required.' });
    return false;
  }
  const user = credentials.slice(0, separator);
  const password = credentials.slice(separator + 1);
  if (user !== ownerUser || password !== ownerPassword) {
    sendJson(response, 401, { error: 'Invalid owner credentials.' });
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

const server = http.createServer(async (request, response) => {
  const url = new URL(request.url, 'http://localhost');

  if (request.method === 'GET' && url.pathname === '/api/owner/status') {
    if (!authorized(request, response)) return;
    sendJson(response, 200, { authenticated: true });
    return;
  }

  if (request.method === 'GET' && url.pathname === '/api/rooms') {
    sendJson(response, 200, readRooms());
    return;
  }

  if ((request.method === 'POST' || request.method === 'DELETE') && url.pathname.startsWith('/api/rooms')) {
    if (!authorized(request, response)) return;
  }

  if (request.method === 'POST' && url.pathname === '/api/rooms') {
    try {
      const room = await readJson(request);
      const name = typeof room.name === 'string' ? room.name.trim().slice(0, 80) : '';
      const description = typeof room.description === 'string' ? room.description.trim().slice(0, 300) : '';
      const price = Number(room.price);
      const quantity = Number(room.quantity);
      if (!name || !description || !Number.isInteger(price) || price < 1 || !Number.isInteger(quantity) || quantity < 1) {
        sendJson(response, 400, { error: 'Enter a valid room name, description, price and quantity.' });
        return;
      }
      if (room.photo && !validPhoto(room.photo)) {
        sendJson(response, 400, { error: 'Photo must be JPG, PNG or WebP and smaller than 2 MB.' });
        return;
      }
      const rooms = readRooms();
      const saved = { id: Date.now().toString(), name, price, quantity, description, photo: room.photo || '' };
      rooms.push(saved);
      writeRooms(rooms);
      sendJson(response, 201, saved);
    } catch (error) {
      sendJson(response, 400, { error: error.message || 'Invalid request.' });
    }
    return;
  }

  if (request.method === 'DELETE' && /^\/api\/rooms\/[^/]+$/.test(url.pathname)) {
    const id = decodeURIComponent(url.pathname.split('/').pop());
    const rooms = readRooms().filter(room => room.id !== id);
    writeRooms(rooms);
    sendJson(response, 200, { removed: true });
    return;
  }

  if (!['GET', 'HEAD'].includes(request.method)) {
    sendJson(response, 405, { error: 'Method not allowed.' });
    return;
  }

  const relative = url.pathname === '/' ? 'godka.html' : url.pathname.replace(/^\/+/, '');
  const file = path.normalize(path.join(root, relative));
  if (!file.startsWith(root + path.sep)) {
    response.writeHead(403);
    response.end('Forbidden');
    return;
  }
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
server.listen(port, () => console.log(`Godka site running on http://localhost:${port}`));
