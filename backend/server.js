require('dotenv').config();
const express = require('express');
const http = require('http');
const cors = require('cors');
const { initDB } = require('./db');
const { initWebSocket } = require('./ws/socket');
const analyzeRouter = require('./routes/analyze');
const logsRouter = require('./routes/logs');
const { startSimulator } = require('./simulator/trafficSimulator');

const app = express();
const server = http.createServer(app);

// ── Middleware ─────────────────────────────────────────────────────────────────
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:5173',
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json({ limit: '1mb' }));

// Request logger
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.path} ${res.statusCode} ${Date.now() - start}ms`);
  });
  next();
});

// ── Health Check ───────────────────────────────────────────────────────────────
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'nids-backend',
    timestamp: new Date().toISOString(),
    uptime: process.uptime()
  });
});

// ── Routes ─────────────────────────────────────────────────────────────────────
app.use('/api/analyze', analyzeRouter);
app.use('/api/logs', logsRouter);

// 404 handler
app.use((req, res) => {
  res.status(404).json({ error: 'Route not found' });
});

// Global error handler
app.use((err, req, res, next) => {
  console.error('[SERVER] Unhandled error:', err);
  res.status(500).json({ error: 'Internal server error', message: err.message });
});

// ── Bootstrap ──────────────────────────────────────────────────────────────────
async function bootstrap() {
  try {
    await initDB();

    const wss = initWebSocket(server);
    app.set('wss', wss);

    const PORT = parseInt(process.env.PORT) || 3001;
    server.listen(PORT, () => {
      console.log(`\n🛡️  NIDS Backend running on http://localhost:${PORT}`);
      console.log(`📡 WebSocket listening on ws://localhost:${PORT}/ws`);
      console.log(`🗄️  PostgreSQL connected\n`);

      if (process.env.ENABLE_SIMULATOR === 'true') {
        console.log('🔁 Starting traffic simulator in 3 seconds...\n');
        setTimeout(() => startSimulator(PORT), 3000);
      }
    });
  } catch (err) {
    console.error('[SERVER] Bootstrap failed:', err);
    process.exit(1);
  }
}

bootstrap();
