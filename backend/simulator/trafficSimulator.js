const axios = require('axios');

// ── NSL-KDD categorical options ────────────────────────────────────────────────
const PROTOCOLS  = ['tcp', 'udp', 'icmp'];
const SERVICES   = [
  'http', 'ftp', 'smtp', 'ssh', 'dns', 'telnet', 'pop3', 'imap',
  'https', 'ftp_data', 'finger', 'domain_u', 'auth', 'nntp', 'time'
];
const FLAGS = ['SF', 'S0', 'REJ', 'RSTO', 'RSTR', 'S1', 'S2', 'S3', 'SH', 'OTH'];

// ── Named attack fingerprints ─────────────────────────────────────────────────
const ATTACK_PROFILES = {
  neptune: {
    label: 'DoS',
    features: {
      duration: 0, protocol_type: 0 /* tcp */, service: 0 /* http */, flag: 1 /* S0 */,
      src_bytes: 0, dst_bytes: 0, land: 0, wrong_fragment: 0, urgent: 0,
      hot: 0, num_failed_logins: 0, logged_in: 0, num_compromised: 0,
      root_shell: 0, su_attempted: 0, num_root: 0, num_file_creations: 0,
      num_shells: 0, num_access_files: 0, num_outbound_cmds: 0,
      is_host_login: 0, is_guest_login: 0,
      count: 511, srv_count: 511,
      serror_rate: 1.0, srv_serror_rate: 1.0, rerror_rate: 0, srv_rerror_rate: 0,
      same_srv_rate: 1.0, diff_srv_rate: 0, srv_diff_host_rate: 0,
      dst_host_count: 255, dst_host_srv_count: 255,
      dst_host_same_srv_rate: 1.0, dst_host_diff_srv_rate: 0,
      dst_host_same_src_port_rate: 0, dst_host_srv_diff_host_rate: 0,
      dst_host_serror_rate: 1.0, dst_host_srv_serror_rate: 1.0,
      dst_host_rerror_rate: 0, dst_host_srv_rerror_rate: 0
    }
  },
  smurf: {
    label: 'DoS',
    features: {
      duration: 0, protocol_type: 2 /* icmp */, service: 5, flag: 0 /* SF */,
      src_bytes: 1032, dst_bytes: 0, land: 0, wrong_fragment: 0, urgent: 0,
      hot: 0, num_failed_logins: 0, logged_in: 0, num_compromised: 0,
      root_shell: 0, su_attempted: 0, num_root: 0, num_file_creations: 0,
      num_shells: 0, num_access_files: 0, num_outbound_cmds: 0,
      is_host_login: 0, is_guest_login: 0,
      count: 511, srv_count: 511,
      serror_rate: 0, srv_serror_rate: 0, rerror_rate: 0, srv_rerror_rate: 0,
      same_srv_rate: 1.0, diff_srv_rate: 0, srv_diff_host_rate: 0,
      dst_host_count: 255, dst_host_srv_count: 255,
      dst_host_same_srv_rate: 1.0, dst_host_diff_srv_rate: 0,
      dst_host_same_src_port_rate: 1.0, dst_host_srv_diff_host_rate: 0,
      dst_host_serror_rate: 0, dst_host_srv_serror_rate: 0,
      dst_host_rerror_rate: 0, dst_host_srv_rerror_rate: 0
    }
  },
  portsweep: {
    label: 'Probe',
    features: {
      duration: 0, protocol_type: 0, service: 0, flag: 0,
      src_bytes: 0, dst_bytes: 0, land: 0, wrong_fragment: 0, urgent: 0,
      hot: 0, num_failed_logins: 0, logged_in: 0, num_compromised: 0,
      root_shell: 0, su_attempted: 0, num_root: 0, num_file_creations: 0,
      num_shells: 0, num_access_files: 0, num_outbound_cmds: 0,
      is_host_login: 0, is_guest_login: 0,
      count: 1, srv_count: 1,
      serror_rate: 0, srv_serror_rate: 0, rerror_rate: 0, srv_rerror_rate: 0,
      same_srv_rate: 0.06, diff_srv_rate: 0.07, srv_diff_host_rate: 0,
      dst_host_count: 255, dst_host_srv_count: 4,
      dst_host_same_srv_rate: 0.02, dst_host_diff_srv_rate: 0.06,
      dst_host_same_src_port_rate: 0, dst_host_srv_diff_host_rate: 0,
      dst_host_serror_rate: 0, dst_host_srv_serror_rate: 0,
      dst_host_rerror_rate: 0.25, dst_host_srv_rerror_rate: 0
    }
  },
  guess_passwd: {
    label: 'R2L',
    features: {
      duration: 0, protocol_type: 0, service: 0, flag: 0,
      src_bytes: 137, dst_bytes: 315, land: 0, wrong_fragment: 0, urgent: 0,
      hot: 0, num_failed_logins: 5, logged_in: 0, num_compromised: 0,
      root_shell: 0, su_attempted: 0, num_root: 0, num_file_creations: 0,
      num_shells: 0, num_access_files: 0, num_outbound_cmds: 0,
      is_host_login: 0, is_guest_login: 0,
      count: 1, srv_count: 1,
      serror_rate: 0, srv_serror_rate: 0, rerror_rate: 0, srv_rerror_rate: 0,
      same_srv_rate: 1.0, diff_srv_rate: 0, srv_diff_host_rate: 0,
      dst_host_count: 10, dst_host_srv_count: 10,
      dst_host_same_srv_rate: 1.0, dst_host_diff_srv_rate: 0,
      dst_host_same_src_port_rate: 0.1, dst_host_srv_diff_host_rate: 0,
      dst_host_serror_rate: 0, dst_host_srv_serror_rate: 0,
      dst_host_rerror_rate: 0, dst_host_srv_rerror_rate: 0
    }
  },
  buffer_overflow: {
    label: 'U2R',
    features: {
      duration: 0, protocol_type: 0, service: 0, flag: 0,
      src_bytes: 94, dst_bytes: 1286, land: 0, wrong_fragment: 0, urgent: 0,
      hot: 1, num_failed_logins: 0, logged_in: 1, num_compromised: 0,
      root_shell: 1, su_attempted: 0, num_root: 0, num_file_creations: 0,
      num_shells: 1, num_access_files: 0, num_outbound_cmds: 0,
      is_host_login: 0, is_guest_login: 0,
      count: 1, srv_count: 1,
      serror_rate: 0, srv_serror_rate: 0, rerror_rate: 0, srv_rerror_rate: 0,
      same_srv_rate: 1.0, diff_srv_rate: 0, srv_diff_host_rate: 0,
      dst_host_count: 1, dst_host_srv_count: 1,
      dst_host_same_srv_rate: 1.0, dst_host_diff_srv_rate: 0,
      dst_host_same_src_port_rate: 1.0, dst_host_srv_diff_host_rate: 0,
      dst_host_serror_rate: 0, dst_host_srv_serror_rate: 0,
      dst_host_rerror_rate: 0, dst_host_srv_rerror_rate: 0
    }
  }
};

// ── Helpers ────────────────────────────────────────────────────────────────────
const rand  = (min, max) => Math.floor(Math.random() * (max - min + 1)) + min;
const randf = (min, max) => Math.random() * (max - min) + min;
const pick  = (arr) => arr[Math.floor(Math.random() * arr.length)];
const ip    = () => `${rand(1, 254)}.${rand(0, 255)}.${rand(0, 255)}.${rand(1, 254)}`;
const localIP = () => `192.168.${rand(0, 2)}.${rand(1, 254)}`;

function generateNormalFeatures() {
  return {
    duration:         rand(0, 3600),
    protocol_type:    rand(0, 2),
    service:          rand(0, 69),
    flag:             0,                // SF
    src_bytes:        rand(200, 100_000),
    dst_bytes:        rand(200, 50_000),
    land:             0,
    wrong_fragment:   0,
    urgent:           0,
    hot:              rand(0, 5),
    num_failed_logins: 0,
    logged_in:        1,
    num_compromised:  0,
    root_shell:       0,
    su_attempted:     0,
    num_root:         0,
    num_file_creations: rand(0, 3),
    num_shells:       0,
    num_access_files: 0,
    num_outbound_cmds: 0,
    is_host_login:    0,
    is_guest_login:   0,
    count:            rand(1, 100),
    srv_count:        rand(1, 50),
    serror_rate:      0,
    srv_serror_rate:  0,
    rerror_rate:      0,
    srv_rerror_rate:  0,
    same_srv_rate:    randf(0.5, 1.0),
    diff_srv_rate:    randf(0, 0.1),
    srv_diff_host_rate: randf(0, 0.1),
    dst_host_count:   rand(1, 255),
    dst_host_srv_count: rand(1, 255),
    dst_host_same_srv_rate:     randf(0.5, 1.0),
    dst_host_diff_srv_rate:     randf(0, 0.1),
    dst_host_same_src_port_rate: randf(0.5, 1.0),
    dst_host_srv_diff_host_rate: randf(0, 0.1),
    dst_host_serror_rate:        0,
    dst_host_srv_serror_rate:    0,
    dst_host_rerror_rate:        0,
    dst_host_srv_rerror_rate:    0,
  };
}

function buildPacket(isAttack) {
  if (isAttack) {
    const attackName = pick(Object.keys(ATTACK_PROFILES));
    const profile = ATTACK_PROFILES[attackName];
    return {
      source_ip:      ip(),
      destination_ip: localIP(),
      protocol:       pick(PROTOCOLS),
      service:        pick(SERVICES),
      attack_hint:    attackName,
      features:       { ...profile.features },
    };
  }
  return {
    source_ip:      ip(),
    destination_ip: localIP(),
    protocol:       pick(PROTOCOLS),
    service:        pick(SERVICES),
    features:       generateNormalFeatures(),
  };
}

// ── Simulator Loop ─────────────────────────────────────────────────────────────
let stats = { sent: 0, attacks: 0, errors: 0 };

function startSimulator(port = 3001) {
  const BASE = `http://localhost:${port}`;
  console.log(`[SIM] 🚀 Traffic simulator running → ${BASE}/api/analyze`);
  console.log(`[SIM]    Attack probability: 30%   Interval: 1–4 s\n`);

  async function sendPacket() {
    const isAttack = Math.random() < 0.30;
    const packet   = buildPacket(isAttack);

    try {
      await axios.post(`${BASE}/api/analyze`, packet, { timeout: 6000 });
      stats.sent++;
      if (isAttack) stats.attacks++;

      if (stats.sent % 20 === 0) {
        console.log(
          `[SIM] Sent: ${stats.sent}  Attacks: ${stats.attacks}  Errors: ${stats.errors}`
        );
      }
    } catch (err) {
      stats.errors++;
    }

    // Stochastic delay — Poisson-ish
    const delay = 800 + Math.random() * 3200;
    setTimeout(sendPacket, delay);
  }

  sendPacket();
  return stats;
}

module.exports = { startSimulator, buildPacket, generateNormalFeatures, ATTACK_PROFILES };
