// Test-only platform shell/signaling. Production game transport is SDK-only.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { resolve, extname, sep } from 'node:path';
import { WebSocketServer } from 'ws';

const root = resolve('dist/multigames');
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.ogg': 'audio/ogg' };
const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1:4173');
  if (url.pathname === '/shell') {
    const room = url.searchParams.get('room') || '123456';
    const id = url.searchParams.get('id') || 'runner-a';
    const name = url.searchParams.get('name') || id;
    const mode = url.searchParams.get('mode') === 'SINGLEPLAYER' ? 'SINGLEPLAYER' : 'MULTIPLAYER';
    const payload = JSON.stringify({ mode, roomCode: room, sessionId: `test-${id}`, localPlayer: { id, name, isGuest: true }, signalingUrl: 'ws://127.0.0.1:4173/signaling' }).replaceAll('<', '\\u003c');
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!doctype html><script>
      window.initCount = 0;
      addEventListener('message', event => {
        if (event.data?.type === 'INIT') window.initCount++;
        if (event.data?.type === 'INIT') event.source.postMessage({ type:'INIT:RESPONSE', requestId:event.data.requestId, payload:${payload} }, '*');
      });
      </script><iframe title="ShadowDog" sandbox="allow-scripts allow-same-origin allow-pointer-lock" src="/index.html?${url.searchParams.has('platformOnly') ? '' : 'room=' + encodeURIComponent(room) + '&'}id=${encodeURIComponent(id)}&name=${encodeURIComponent(name)}" style="border:0;width:100%;height:100vh"></iframe>`);
    return;
  }
  const path = resolve(root, '.' + decodeURIComponent(url.pathname === '/' ? '/index.html' : url.pathname));
  if (!path.startsWith(root + sep)) { res.writeHead(403); res.end(); return; }
  try { const body = await readFile(path); res.writeHead(200, { 'Content-Type': types[extname(path)] || 'application/octet-stream' }); res.end(body); }
  catch { if (!res.headersSent) res.writeHead(404); res.end(); }
});
const sockets = new WebSocketServer({ noServer: true });
const simulated = new WebSocketServer({ noServer: true });
server.on('upgrade', (req, socket, head) => {
  const target = req.url === '/signaling' ? sockets : req.url === '/test-transport' ? simulated : null;
  if (!target) { socket.destroy(); return; }
  target.handleUpgrade(req, socket, head, (ws) => target.emit('connection', ws, req));
});
const rooms = new Map();
const send = (socket, data) => { if (socket.readyState === 1) socket.send(JSON.stringify(data)); };
const lobby = (room) => ({ roomCode: room.code, status: 'IN_PROGRESS', hostId: room.host, maxPlayers: 2, players: [...room.players.values()].map((entry) => ({ ...entry.player, isHost: entry.player.id === room.host })) });
sockets.on('connection', (socket) => {
  let joined = null;
  let id = null;
  socket.on('message', (raw) => {
    const message = JSON.parse(String(raw));
    if (message.type === 'ATTACH') {
      id = message.player.id;
      let room = rooms.get(message.roomCode);
      if (!room) { room = { code: message.roomCode, host: id, epoch: 1, players: new Map() }; rooms.set(room.code, room); }
      if (room.players.size >= 2 && !room.players.has(id)) { socket.close(1008, 'Room full'); return; }
      joined = room;
      room.players.set(id, { player: message.player, socket });
      send(socket, { type: 'ROOM_STATE', lobby: lobby(room), epoch: room.epoch });
      for (const [peer, entry] of room.players) if (peer !== id) send(entry.socket, { type: 'PEER_JOINED', player: message.player, lobby: lobby(room), epoch: room.epoch });
    } else if (joined && ['OFFER', 'ANSWER', 'ICE_CANDIDATE'].includes(message.type)) {
      const target = joined.players.get(message.targetId);
      if (target) send(target.socket, { ...message, fromId: id, epoch: joined.epoch });
    }
  });
  socket.on('close', () => {
    if (!joined || joined.players.get(id)?.socket !== socket) return;
    const room = joined;
    room.players.delete(id);
    if (!room.players.size) { rooms.delete(room.code); return; }
    const changed = room.host === id;
    if (changed) { room.host = room.players.keys().next().value; room.epoch++; }
    for (const entry of room.players.values()) {
      send(entry.socket, { type: 'PEER_LEFT', playerId: id, reason: 'LEFT_LOBBY', lobby: lobby(room), epoch: room.epoch });
      if (changed) send(entry.socket, { type: 'HOST_PROMOTED', hostId: room.host, epoch: room.epoch });
    }
  });
});
const simulatedRooms = new Map();
simulated.on('connection', (socket) => {
  let room;
  let id;
  const publish = () => {
    for (const entry of room.values()) send(entry.socket, { type: 'CONTEXT', hostId: room.keys().next().value, players: [...room.values()].map((value) => value.player) });
  };
  socket.on('message', (raw) => {
    const message = JSON.parse(String(raw));
    if (message.type === 'ATTACH') {
      if (!simulatedRooms.has(message.roomCode)) simulatedRooms.set(message.roomCode, new Map());
      room = simulatedRooms.get(message.roomCode); id = message.player.id;
      room.set(id, { socket, player: message.player }); publish();
    } else if (room) {
      for (const [peer, entry] of room) if (peer !== id && (!message.target || message.target === peer)) send(entry.socket, { ...message, sender: id });
    }
  });
  socket.on('close', () => { if (room?.get(id)?.socket === socket) { room.delete(id); publish(); } });
});
server.listen(4173, '127.0.0.1');
