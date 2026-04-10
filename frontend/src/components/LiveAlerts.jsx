export default function LiveAlerts({ alerts, status, onClear }) {
  const badge = {
    open:       { color: '#22c55e', label: 'LIVE' },
    connecting: { color: '#f59e0b', label: 'CONNECTING' },
    closed:     { color: '#ef4444', label: 'DISCONNECTED' },
    error:      { color: '#ef4444', label: 'ERROR' },
  }[status] || { color: '#94a3b8', label: 'UNKNOWN' };

  return (
    <div style={S.panel}>
      {/* Header */}
      <div style={S.header}>
        <div style={S.headerLeft}>
          <span style={{ ...S.dot, background: badge.color, boxShadow: status === 'open' ? `0 0 6px ${badge.color}` : 'none' }} />
          <h3 style={S.title}>Live Alerts</h3>
          <span style={{ ...S.badge, color: badge.color, borderColor: badge.color + '40' }}>
            {badge.label}
          </span>
        </div>
        <div style={S.headerRight}>
          <span style={S.count}>{alerts.length} events</span>
          {alerts.length > 0 && (
            <button style={S.clearBtn} onClick={onClear}>Clear</button>
          )}
        </div>
      </div>

      {/* Feed */}
      <div style={S.feed}>
        {alerts.length === 0 ? (
          <div style={S.empty}>
            <p style={S.emptyIcon}>📡</p>
            <p style={S.emptyText}>Listening for network events...</p>
          </div>
        ) : (
          alerts.map((a) => (
            <AlertRow key={a.id + a.receivedAt} alert={a} />
          ))
        )}
      </div>
    </div>
  );
}

function AlertRow({ alert }) {
  const isAttack = alert.type === 'ATTACK_DETECTED';
  const d = alert.data || {};

  return (
    <div style={{ ...S.row, borderLeftColor: isAttack ? '#ef4444' : '#22c55e' }}>
      <span style={{ ...S.rowIcon }}>{isAttack ? '🚨' : '✅'}</span>
      <div style={S.rowBody}>
        <div style={S.rowTop}>
          <span style={{ ...S.pill, background: isAttack ? 'rgba(239,68,68,0.15)' : 'rgba(34,197,94,0.12)', color: isAttack ? '#fca5a5' : '#86efac' }}>
            {isAttack ? (d.attack_type || 'ATTACK') : 'NORMAL'}
          </span>
          <span style={S.srcIp}>{d.source_ip || '—'}</span>
          <span style={S.arrow}>→</span>
          <span style={S.dstIp}>{d.destination_ip || '—'}</span>
        </div>
        <div style={S.rowBottom}>
          <span style={S.meta}>{d.protocol?.toUpperCase() || '—'}</span>
          <span style={S.meta}>{d.service || '—'}</span>
          {d.confidence && <span style={S.meta}>{(d.confidence * 100).toFixed(1)}% conf</span>}
          <span style={S.time}>{fmtTime(alert.receivedAt)}</span>
        </div>
      </div>
    </div>
  );
}

const fmtTime = (iso) => {
  if (!iso) return '';
  const d = new Date(iso);
  return d.toLocaleTimeString('en-US', { hour12: false });
};

const S = {
  panel:      { background: '#1e293b', border: '1px solid #334155', borderRadius: 12, display: 'flex', flexDirection: 'column', overflow: 'hidden' },
  header:     { display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '14px 18px', borderBottom: '1px solid #334155', flexShrink: 0 },
  headerLeft: { display: 'flex', alignItems: 'center', gap: 8 },
  headerRight:{ display: 'flex', alignItems: 'center', gap: 12 },
  dot:        { width: 8, height: 8, borderRadius: '50%', flexShrink: 0 },
  title:      { color: '#f1f5f9', fontWeight: 600, fontSize: 14 },
  badge:      { fontSize: 10, fontWeight: 700, letterSpacing: '0.08em', border: '1px solid', borderRadius: 4, padding: '2px 6px' },
  count:      { color: '#475569', fontSize: 12 },
  clearBtn:   { fontSize: 11, color: '#64748b', background: 'none', border: '1px solid #334155', borderRadius: 4, padding: '3px 8px', cursor: 'pointer' },
  feed:       { overflowY: 'auto', maxHeight: 420, padding: '8px 0' },
  empty:      { display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: 160, gap: 8 },
  emptyIcon:  { fontSize: 32 },
  emptyText:  { color: '#475569', fontSize: 13 },
  row:        { display: 'flex', alignItems: 'center', gap: 10, padding: '8px 18px', borderLeft: '3px solid transparent', transition: 'background .15s', borderBottom: '1px solid rgba(51,65,85,0.5)' },
  rowIcon:    { fontSize: 16, flexShrink: 0 },
  rowBody:    { flex: 1, minWidth: 0 },
  rowTop:     { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
  rowBottom:  { display: 'flex', alignItems: 'center', gap: 10, marginTop: 3 },
  pill:       { fontSize: 11, fontWeight: 700, padding: '2px 7px', borderRadius: 4, letterSpacing: '0.05em', flexShrink: 0 },
  srcIp:      { fontSize: 12, color: '#94a3b8', fontFamily: 'monospace' },
  dstIp:      { fontSize: 12, color: '#94a3b8', fontFamily: 'monospace' },
  arrow:      { color: '#475569', fontSize: 11 },
  meta:       { fontSize: 11, color: '#475569', background: '#0f172a', padding: '1px 6px', borderRadius: 3 },
  time:       { fontSize: 11, color: '#334155', marginLeft: 'auto' },
};
