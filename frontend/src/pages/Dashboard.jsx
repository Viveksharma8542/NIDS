import { useState, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { fetchLogs, fetchStats, fetchHealth } from '../api';
import { useNIDSSocket } from '../hooks/useNIDSSocket';
import StatCards from '../components/StatCards';
import LiveAlerts from '../components/LiveAlerts';
import Charts from '../components/Charts';
import LogTable from '../components/LogTable';

const POLL_INTERVAL = 15_000; // re-fetch stats + logs every 15 s

export default function Dashboard() {
  const navigate  = useNavigate();
  const user      = localStorage.getItem('nids_user') || 'analyst';

  const [stats,       setStats]       = useState(null);
  const [logs,        setLogs]        = useState([]);
  const [logTotal,    setLogTotal]    = useState(0);
  const [currentPage, setCurrentPage] = useState(1);
  const [filterPred,  setFilterPred]  = useState(undefined);
  const [loading,     setLoading]     = useState(true);
  const [health,      setHealth]      = useState(null);
  const [tab,         setTab]         = useState('overview'); // overview | logs

  const { alerts, status: wsStatus, clearAlerts } = useNIDSSocket();

  // ── Data Loaders ─────────────────────────────────────────────────────────────
  const loadStats = useCallback(async () => {
    try {
      const data = await fetchStats();
      setStats(data.data);
    } catch (_) {}
  }, []);

  const loadLogs = useCallback(async () => {
    try {
      const offset = (currentPage - 1) * 20;
      const data = await fetchLogs({ limit: 20, offset, prediction: filterPred });
      setLogs(data.data);
      setLogTotal(data.meta.total);
    } catch (_) {}
  }, [currentPage, filterPred]);

  const loadHealth = useCallback(async () => {
    const h = await fetchHealth();
    setHealth(h);
  }, []);

  const loadAll = useCallback(async () => {
    setLoading(true);
    await Promise.all([loadStats(), loadLogs(), loadHealth()]);
    setLoading(false);
  }, [loadStats, loadLogs, loadHealth]);

  // ── Lifecycle ─────────────────────────────────────────────────────────────────
  useEffect(() => {
    loadAll();
    const interval = setInterval(() => {
      loadStats();
      loadLogs();
    }, POLL_INTERVAL);
    return () => clearInterval(interval);
  }, [loadAll]);

  useEffect(() => { loadLogs(); }, [loadLogs]);

  // Re-fetch logs when a new WS event arrives (debounced)
  useEffect(() => {
    if (alerts.length === 0) return;
    const t = setTimeout(() => { loadStats(); loadLogs(); }, 2000);
    return () => clearTimeout(t);
  }, [alerts.length]);

  // ── Auth ──────────────────────────────────────────────────────────────────────
  const logout = () => {
    localStorage.removeItem('nids_token');
    localStorage.removeItem('nids_user');
    navigate('/login');
  };

  const attackAlerts = alerts.filter(a => a.type === 'ATTACK_DETECTED');

  return (
    <div style={S.page}>
      {/* ── Sidebar ── */}
      <aside style={S.sidebar}>
        <div style={S.brand}>
          <span style={S.brandIcon}>🛡️</span>
          <div>
            <p style={S.brandName}>NIDS</p>
            <p style={S.brandSub}>Console</p>
          </div>
        </div>

        <nav style={S.nav}>
          {[
            { id: 'overview', label: 'Overview',   icon: '📊' },
            { id: 'logs',     label: 'Logs',       icon: '📋' },
          ].map(item => (
            <button
              key={item.id}
              style={{ ...S.navBtn, ...(tab === item.id ? S.navBtnActive : {}) }}
              onClick={() => setTab(item.id)}
            >
              <span>{item.icon}</span>
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div style={S.sideFooter}>
          {/* Health indicator */}
          <div style={S.healthBox}>
            <p style={S.healthTitle}>Services</p>
            <HealthRow label="API"     ok={health?.status === 'ok'} />
            <HealthRow label="Socket"  ok={wsStatus === 'open'} />
          </div>

          <div style={S.userRow}>
            <div style={S.avatar}>{user[0].toUpperCase()}</div>
            <div>
              <p style={S.userName}>{user}</p>
              <p style={S.userRole}>Analyst</p>
            </div>
            <button style={S.logoutBtn} onClick={logout} title="Logout">⏏</button>
          </div>
        </div>
      </aside>

      {/* ── Main ── */}
      <main style={S.main}>
        {/* Top bar */}
        <header style={S.topbar}>
          <div>
            <h2 style={S.pageTitle}>{tab === 'overview' ? 'Dashboard Overview' : 'Intrusion Logs'}</h2>
            <p style={S.pageSubtitle}>
              {loading ? 'Refreshing...' : `Last updated ${new Date().toLocaleTimeString()}`}
            </p>
          </div>

          {attackAlerts.length > 0 && (
            <div style={S.alertBanner}>
              <span>🚨</span>
              <span>{attackAlerts.length} new attack{attackAlerts.length > 1 ? 's' : ''} detected</span>
            </div>
          )}

          <button style={S.refreshBtn} onClick={loadAll}>
            {loading ? '⟳' : '↻'} Refresh
          </button>
        </header>

        {/* Content */}
        <div style={S.content}>
          {tab === 'overview' && (
            <>
              <StatCards stats={stats} />

              <div style={S.twoCol}>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <Charts stats={stats} />
                </div>
                <div style={{ width: 360, flexShrink: 0 }}>
                  <LiveAlerts alerts={alerts} status={wsStatus} onClear={clearAlerts} />
                </div>
              </div>
            </>
          )}

          {tab === 'logs' && (
            <LogTable
              logs={logs}
              total={logTotal}
              currentPage={currentPage}
              onPageChange={setCurrentPage}
              onFilterChange={(pred) => { setFilterPred(pred); setCurrentPage(1); }}
            />
          )}
        </div>
      </main>
    </div>
  );
}

function HealthRow({ label, ok }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginTop: 6 }}>
      <span style={{ fontSize: 11, color: '#64748b' }}>{label}</span>
      <span style={{ fontSize: 10, fontWeight: 700, color: ok ? '#22c55e' : '#ef4444', letterSpacing: '0.05em' }}>
        {ok ? 'UP' : 'DOWN'}
      </span>
    </div>
  );
}

const S = {
  page:        { display: 'flex', height: '100vh', background: '#0f172a', color: '#f1f5f9', overflow: 'hidden' },
  sidebar:     { width: 220, background: '#1e293b', borderRight: '1px solid #334155', display: 'flex', flexDirection: 'column', flexShrink: 0 },
  brand:       { display: 'flex', alignItems: 'center', gap: 10, padding: '20px 16px', borderBottom: '1px solid #334155' },
  brandIcon:   { fontSize: 28 },
  brandName:   { fontSize: 18, fontWeight: 700, color: '#f1f5f9', lineHeight: 1 },
  brandSub:    { fontSize: 10, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.1em' },
  nav:         { padding: '12px 10px', flex: 1 },
  navBtn:      { display: 'flex', alignItems: 'center', gap: 10, width: '100%', padding: '9px 12px', background: 'none', border: 'none', borderRadius: 8, color: '#64748b', fontSize: 13, cursor: 'pointer', textAlign: 'left', marginBottom: 2, fontWeight: 500 },
  navBtnActive:{ background: 'rgba(59,130,246,0.15)', color: '#93c5fd' },
  sideFooter:  { padding: '12px', borderTop: '1px solid #334155' },
  healthBox:   { background: '#0f172a', borderRadius: 8, padding: '10px 12px', marginBottom: 12 },
  healthTitle: { fontSize: 10, color: '#475569', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: 2 },
  userRow:     { display: 'flex', alignItems: 'center', gap: 8 },
  avatar:      { width: 30, height: 30, borderRadius: '50%', background: '#3b82f6', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 13, fontWeight: 700, flexShrink: 0 },
  userName:    { fontSize: 12, color: '#f1f5f9', fontWeight: 600 },
  userRole:    { fontSize: 10, color: '#475569' },
  logoutBtn:   { marginLeft: 'auto', background: 'none', border: 'none', color: '#475569', fontSize: 14, cursor: 'pointer', padding: 4 },
  main:        { flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' },
  topbar:      { display: 'flex', alignItems: 'center', gap: 16, padding: '16px 24px', borderBottom: '1px solid #1e293b', flexShrink: 0 },
  pageTitle:   { fontSize: 18, fontWeight: 700, color: '#f1f5f9' },
  pageSubtitle:{ fontSize: 11, color: '#475569', marginTop: 2 },
  alertBanner: { display: 'flex', alignItems: 'center', gap: 6, padding: '6px 14px', background: 'rgba(239,68,68,0.12)', border: '1px solid rgba(239,68,68,0.25)', borderRadius: 8, color: '#fca5a5', fontSize: 12, fontWeight: 600, animation: 'pulse 2s infinite' },
  refreshBtn:  { marginLeft: 'auto', padding: '7px 16px', background: '#0f172a', border: '1px solid #334155', borderRadius: 8, color: '#94a3b8', fontSize: 12, cursor: 'pointer' },
  content:     { flex: 1, overflowY: 'auto', padding: 24, display: 'flex', flexDirection: 'column', gap: 20 },
  twoCol:      { display: 'flex', gap: 20, alignItems: 'flex-start' },
};
