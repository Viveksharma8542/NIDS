const { Pool } = require('pg');

// ── Connection Pool ────────────────────────────────────────────────────────────
const pool = new Pool({
  host:     process.env.DB_HOST     || 'localhost',
  port:     parseInt(process.env.DB_PORT) || 5432,
  database: process.env.DB_NAME     || 'nids_db',
  user:     process.env.DB_USER     || 'postgres',
  password: process.env.DB_PASSWORD || 'postgres',
  max: 20,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 2000,
});

pool.on('error', (err) => {
  console.error('[DB] Unexpected idle-client error:', err.message);
});

pool.on('connect', () => {
  console.log('[DB] New client connected to pool');
});

// ── Schema Initialization ──────────────────────────────────────────────────────
async function initDB() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS intrusion_logs (
        id                SERIAL PRIMARY KEY,
        timestamp         TIMESTAMPTZ       NOT NULL DEFAULT NOW(),
        source_ip         VARCHAR(45)       NOT NULL DEFAULT '0.0.0.0',
        destination_ip    VARCHAR(45)       NOT NULL DEFAULT '0.0.0.0',
        protocol          VARCHAR(20)       NOT NULL DEFAULT 'unknown',
        service           VARCHAR(50)       NOT NULL DEFAULT 'unknown',
        duration          INTEGER           NOT NULL DEFAULT 0,
        src_bytes         BIGINT            NOT NULL DEFAULT 0,
        dst_bytes         BIGINT            NOT NULL DEFAULT 0,
        prediction        VARCHAR(20)       NOT NULL,
        attack_type       VARCHAR(50),
        confidence        DECIMAL(6,4),
        features          JSONB,
        raw_input         JSONB
      );
    `);

    // Performance indexes
    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_logs_timestamp
        ON intrusion_logs(timestamp DESC);
    `);
    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_logs_prediction
        ON intrusion_logs(prediction);
    `);
    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_logs_attack_type
        ON intrusion_logs(attack_type)
        WHERE attack_type IS NOT NULL;
    `);
    await client.query(`
      CREATE INDEX IF NOT EXISTS idx_logs_source_ip
        ON intrusion_logs(source_ip);
    `);

    console.log('[DB] ✅ Schema initialized — intrusion_logs table ready');
  } finally {
    client.release();
  }
}

// ── Write ──────────────────────────────────────────────────────────────────────
async function insertLog(data) {
  const sql = `
    INSERT INTO intrusion_logs
      (source_ip, destination_ip, protocol, service, duration,
       src_bytes, dst_bytes, prediction, attack_type, confidence,
       features, raw_input)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
    RETURNING *
  `;
  const values = [
    data.source_ip,
    data.destination_ip,
    data.protocol,
    data.service,
    data.duration      || 0,
    data.src_bytes     || 0,
    data.dst_bytes     || 0,
    data.prediction,
    data.attack_type   || null,
    data.confidence    || null,
    data.features      ? JSON.stringify(data.features)   : null,
    data.raw_input     ? JSON.stringify(data.raw_input)  : null,
  ];
  const result = await pool.query(sql, values);
  return result.rows[0];
}

// ── Read ───────────────────────────────────────────────────────────────────────
async function getLogs({ limit = 50, offset = 0, prediction, attack_type, startDate, endDate } = {}) {
  const conditions = ['1=1'];
  const params = [];
  let i = 1;

  if (prediction)  { conditions.push(`prediction = $${i++}`);  params.push(prediction); }
  if (attack_type) { conditions.push(`attack_type = $${i++}`); params.push(attack_type); }
  if (startDate)   { conditions.push(`timestamp >= $${i++}`);  params.push(startDate); }
  if (endDate)     { conditions.push(`timestamp <= $${i++}`);  params.push(endDate); }

  const sql = `
    SELECT * FROM intrusion_logs
    WHERE ${conditions.join(' AND ')}
    ORDER BY timestamp DESC
    LIMIT $${i++} OFFSET $${i++}
  `;
  params.push(parseInt(limit), parseInt(offset));

  const result = await pool.query(sql, params);
  return result.rows;
}

async function getLogCount({ prediction, startDate, endDate } = {}) {
  const conditions = ['1=1'];
  const params = [];
  let i = 1;
  if (prediction) { conditions.push(`prediction = $${i++}`); params.push(prediction); }
  if (startDate)  { conditions.push(`timestamp >= $${i++}`); params.push(startDate); }
  if (endDate)    { conditions.push(`timestamp <= $${i++}`); params.push(endDate); }

  const sql = `SELECT COUNT(*) FROM intrusion_logs WHERE ${conditions.join(' AND ')}`;
  const result = await pool.query(sql, params);
  return parseInt(result.rows[0].count);
}

// ── Aggregates ─────────────────────────────────────────────────────────────────
async function getStats() {
  const [summary, byType, byHour, topSources] = await Promise.all([
    // Overall summary
    pool.query(`
      SELECT
        COUNT(*)                                                          AS total,
        COUNT(*) FILTER (WHERE prediction = 'attack')                    AS attacks,
        COUNT(*) FILTER (WHERE prediction = 'normal')                    AS normal,
        COUNT(*) FILTER (WHERE prediction = 'attack'
                           AND timestamp  > NOW() - INTERVAL '1 hour')  AS attacks_last_hour,
        COUNT(*) FILTER (WHERE prediction = 'attack'
                           AND timestamp  > NOW() - INTERVAL '24 hours') AS attacks_last_day
      FROM intrusion_logs
    `),

    // Attack breakdown by type
    pool.query(`
      SELECT attack_type, COUNT(*) AS count
      FROM intrusion_logs
      WHERE prediction = 'attack' AND attack_type IS NOT NULL
      GROUP BY attack_type
      ORDER BY count DESC
      LIMIT 10
    `),

    // Hourly activity (last 24 hrs)
    pool.query(`
      SELECT
        date_trunc('hour', timestamp)                              AS hour,
        COUNT(*)                                                   AS total,
        COUNT(*) FILTER (WHERE prediction = 'attack')              AS attacks,
        COUNT(*) FILTER (WHERE prediction = 'normal')              AS normal
      FROM intrusion_logs
      WHERE timestamp > NOW() - INTERVAL '24 hours'
      GROUP BY hour
      ORDER BY hour
    `),

    // Top attacking source IPs
    pool.query(`
      SELECT source_ip, COUNT(*) AS count
      FROM intrusion_logs
      WHERE prediction = 'attack'
      GROUP BY source_ip
      ORDER BY count DESC
      LIMIT 10
    `),
  ]);

  return {
    summary:    summary.rows[0],
    byType:     byType.rows,
    byHour:     byHour.rows,
    topSources: topSources.rows,
  };
}

module.exports = { pool, initDB, insertLog, getLogs, getLogCount, getStats };
