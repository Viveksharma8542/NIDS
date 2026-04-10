export default function StatCards({ stats }) {
  const s = stats?.summary || {};

  const cards = [
    { label: 'Total Events',      value: fmt(s.total),             icon: '📊', color: '#3b82f6', bg: 'rgba(59,130,246,0.08)' },
    { label: 'Attacks Detected',  value: fmt(s.attacks),           icon: '🚨', color: '#ef4444', bg: 'rgba(239,68,68,0.08)'  },
    { label: 'Normal Traffic',    value: fmt(s.normal),            icon: '✅', color: '#22c55e', bg: 'rgba(34,197,94,0.08)'  },
    { label: 'Last Hour Attacks', value: fmt(s.attacks_last_hour), icon: '⚡', color: '#f59e0b', bg: 'rgba(245,158,11,0.08)' },
  ];

  return (
    <div style={S.grid}>
      {cards.map((c, i) => (
        <div key={i} style={{ ...S.card, borderColor: c.color + '40', background: c.bg }}>
          <span style={S.icon}>{c.icon}</span>
          <div>
            <p style={S.val}>{c.value}</p>
            <p style={S.lbl}>{c.label}</p>
          </div>
        </div>
      ))}
    </div>
  );
}

const fmt = (n) => n == null ? '—' : Number(n).toLocaleString();

const S = {
  grid: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 16 },
  card: { display: 'flex', alignItems: 'center', gap: 16, padding: '20px 24px', borderRadius: 12, border: '1px solid', transition: 'transform .15s' },
  icon: { fontSize: 28 },
  val:  { fontSize: 28, fontWeight: 700, color: '#f1f5f9', lineHeight: 1 },
  lbl:  { fontSize: 12, color: '#64748b', marginTop: 4, fontWeight: 500, textTransform: 'uppercase', letterSpacing: '0.05em' },
};
