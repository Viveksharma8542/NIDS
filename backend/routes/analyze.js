const express = require('express');
const axios = require('axios');
const { insertLog } = require('../db');
const { broadcast } = require('../ws/socket');

const router = express.Router();
const ML_TIMEOUT = 8000; // 8 s

// ── POST /api/analyze ──────────────────────────────────────────────────────────
// Body: { source_ip, destination_ip, protocol, service, features: { ...41 NSL-KDD fields } }
router.post('/', async (req, res) => {
  try {
    const trafficData = req.body;

    // ── Validate ────────────────────────────────────────────────────────────────
    if (!trafficData || typeof trafficData !== 'object') {
      return res.status(400).json({ error: 'Request body must be a JSON object' });
    }
    if (!trafficData.features || typeof trafficData.features !== 'object') {
      return res.status(400).json({ error: 'Missing or invalid "features" field' });
    }

    // ── Call Python ML Service ──────────────────────────────────────────────────
    const ML_URL = process.env.ML_API_URL || 'http://localhost:5000';
    let mlResult;

    try {
      const mlResponse = await axios.post(
        `${ML_URL}/predict`,
        { features: trafficData.features },
        { timeout: ML_TIMEOUT }
      );
      mlResult = mlResponse.data;
    } catch (mlErr) {
      if (mlErr.code === 'ECONNREFUSED' || mlErr.code === 'ETIMEDOUT') {
        return res.status(503).json({
          error: 'ML service unavailable',
          hint: 'Make sure the Python Flask server is running on port 5000'
        });
      }
      throw mlErr;
    }

    const { prediction, attack_type, confidence, processed_features } = mlResult;

    // ── Persist to PostgreSQL ───────────────────────────────────────────────────
    const logEntry = await insertLog({
      source_ip:      trafficData.source_ip      || generateRandomIP(),
      destination_ip: trafficData.destination_ip || generateRandomIP(),
      protocol:       trafficData.protocol       || 'tcp',
      service:        trafficData.service        || 'unknown',
      duration:       trafficData.features.duration  || 0,
      src_bytes:      trafficData.features.src_bytes || 0,
      dst_bytes:      trafficData.features.dst_bytes || 0,
      prediction,
      attack_type:    attack_type || null,
      confidence,
      features:       processed_features || trafficData.features,
      raw_input:      trafficData,
    });

    // ── Broadcast via WebSocket ─────────────────────────────────────────────────
    const wss = req.app.get('wss');
    broadcast(wss, {
      type:      prediction === 'attack' ? 'ATTACK_DETECTED' : 'NORMAL_TRAFFIC',
      data:      logEntry,
      timestamp: new Date().toISOString(),
    });

    // ── Respond ─────────────────────────────────────────────────────────────────
    return res.status(201).json({
      success:     true,
      id:          logEntry.id,
      prediction,
      attack_type: attack_type || null,
      confidence,
      timestamp:   logEntry.timestamp,
    });

  } catch (err) {
    console.error('[ANALYZE] Unexpected error:', err.message);
    res.status(500).json({ error: 'Analysis pipeline failed', details: err.message });
  }
});

// ── POST /api/analyze/batch ────────────────────────────────────────────────────
// Send multiple packets at once (for bulk import / testing)
router.post('/batch', async (req, res) => {
  try {
    const { samples } = req.body;
    if (!Array.isArray(samples) || samples.length === 0) {
      return res.status(400).json({ error: 'samples must be a non-empty array' });
    }
    if (samples.length > 100) {
      return res.status(400).json({ error: 'Maximum 100 samples per batch' });
    }

    const ML_URL = process.env.ML_API_URL || 'http://localhost:5000';
    const mlRes = await axios.post(
      `${ML_URL}/batch-predict`,
      { samples: samples.map(s => s.features) },
      { timeout: 15000 }
    );

    const results = [];
    const wss = req.app.get('wss');

    for (let i = 0; i < samples.length; i++) {
      const s = samples[i];
      const r = mlRes.data.results[i];
      const logEntry = await insertLog({
        source_ip:      s.source_ip      || generateRandomIP(),
        destination_ip: s.destination_ip || generateRandomIP(),
        protocol:       s.protocol       || 'tcp',
        service:        s.service        || 'unknown',
        duration:       s.features?.duration  || 0,
        src_bytes:      s.features?.src_bytes || 0,
        dst_bytes:      s.features?.dst_bytes || 0,
        prediction:     r.prediction,
        attack_type:    r.attack_type || null,
        confidence:     r.confidence,
        features:       s.features,
        raw_input:      s,
      });

      broadcast(wss, {
        type: r.prediction === 'attack' ? 'ATTACK_DETECTED' : 'NORMAL_TRAFFIC',
        data: logEntry,
        timestamp: new Date().toISOString(),
      });

      results.push({ id: logEntry.id, prediction: r.prediction, attack_type: r.attack_type });
    }

    res.status(201).json({ success: true, processed: results.length, results });
  } catch (err) {
    console.error('[BATCH] Error:', err.message);
    res.status(500).json({ error: err.message });
  }
});

// ── Utility ────────────────────────────────────────────────────────────────────
function generateRandomIP() {
  return Array.from({ length: 4 }, () => Math.floor(Math.random() * 255)).join('.');
}

module.exports = router;
