const express = require('express');
const { getLogs, getLogCount, getStats } = require('../db');

const router = express.Router();

// ── GET /api/logs ──────────────────────────────────────────────────────────────
// Query params: limit, offset, prediction (normal|attack), attack_type, startDate, endDate
router.get('/', async (req, res) => {
  try {
    const {
      limit      = 50,
      offset     = 0,
      prediction,
      attack_type,
      startDate,
      endDate,
    } = req.query;

    // Validate
    if (limit > 500) {
      return res.status(400).json({ error: 'limit cannot exceed 500' });
    }
    if (prediction && !['normal', 'attack'].includes(prediction)) {
      return res.status(400).json({ error: 'prediction must be "normal" or "attack"' });
    }

    const [logs, total] = await Promise.all([
      getLogs({ limit, offset, prediction, attack_type, startDate, endDate }),
      getLogCount({ prediction, startDate, endDate }),
    ]);

    res.json({
      success: true,
      data:    logs,
      meta: {
        total,
        limit:  parseInt(limit),
        offset: parseInt(offset),
        returned: logs.length,
      },
    });

  } catch (err) {
    console.error('[LOGS GET] Error:', err.message);
    res.status(500).json({ error: 'Failed to fetch logs' });
  }
});

// ── GET /api/logs/stats ────────────────────────────────────────────────────────
router.get('/stats', async (req, res) => {
  try {
    const stats = await getStats();
    res.json({ success: true, data: stats });
  } catch (err) {
    console.error('[LOGS STATS] Error:', err.message);
    res.status(500).json({ error: 'Failed to fetch stats' });
  }
});

// ── GET /api/logs/:id ──────────────────────────────────────────────────────────
router.get('/:id', async (req, res) => {
  try {
    const { id } = req.params;
    if (isNaN(id)) return res.status(400).json({ error: 'Invalid ID' });

    const { pool } = require('../db');
    const result = await pool.query(
      'SELECT * FROM intrusion_logs WHERE id = $1',
      [parseInt(id)]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Log entry not found' });
    }
    res.json({ success: true, data: result.rows[0] });
  } catch (err) {
    console.error('[LOGS GET BY ID] Error:', err.message);
    res.status(500).json({ error: 'Failed to fetch log' });
  }
});

module.exports = router;
