const { WebSocketServer, OPEN } = require('ws');

let wss;

// ── Server Init ────────────────────────────────────────────────────────────────
function initWebSocket(server) {
  wss = new WebSocketServer({ server, path: '/ws' });

  wss.on('connection', (ws, req) => {
    const clientIP = req.socket.remoteAddress;
    ws.isAlive = true;

    console.log(`[WS] Client connected: ${clientIP}  (total: ${wss.clients.size})`);

    // Greeting
    safeSend(ws, {
      type: 'CONNECTED',
      message: 'NIDS WebSocket active',
      timestamp: new Date().toISOString(),
    });

    // Client messages
    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw);
        if (msg.type === 'PING') {
          safeSend(ws, { type: 'PONG', timestamp: new Date().toISOString() });
        }
      } catch (_) {}
    });

    ws.on('pong', () => { ws.isAlive = true; });

    ws.on('close', (code) => {
      console.log(`[WS] Client disconnected (code ${code}). Remaining: ${wss.clients.size}`);
    });

    ws.on('error', (err) => {
      console.error('[WS] Client error:', err.message);
    });
  });

  // Heartbeat — drop stale connections every 30 s
  const heartbeat = setInterval(() => {
    wss.clients.forEach((ws) => {
      if (!ws.isAlive) return ws.terminate();
      ws.isAlive = false;
      ws.ping();
    });
  }, 30_000);

  wss.on('close', () => clearInterval(heartbeat));

  console.log('[WS] ✅ WebSocket server initialized on path /ws');
  return wss;
}

// ── Helpers ────────────────────────────────────────────────────────────────────
function safeSend(ws, payload) {
  if (ws.readyState === OPEN) {
    try { ws.send(JSON.stringify(payload)); } catch (_) {}
  }
}

function broadcast(wssInstance, payload) {
  const target = wssInstance || wss;
  if (!target) return;
  const message = JSON.stringify(payload);
  let sent = 0;
  target.clients.forEach((client) => {
    if (client.readyState === OPEN) {
      try { client.send(message); sent++; } catch (_) {}
    }
  });
  return sent;
}

module.exports = { initWebSocket, broadcast, safeSend };
