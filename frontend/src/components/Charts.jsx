import {
  BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  PieChart, Pie, Cell, ResponsiveContainer, LineChart, Line,
} from 'recharts';

const COLORS = ['#ef4444', '#f59e0b', '#3b82f6', '#8b5cf6', '#22c55e', '#06b6d4', '#ec4899', '#84cc16'];

export default function Charts({ stats }) {
  const byType = stats?.byType   || [];
  const byHour = stats?.byHour   || [];
  const topSrc = stats?.topSources || [];

  const hourlyData = byHour.map(r => ({
    hour:    new Date(r.hour).toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', hour12: false }),
    attacks: Number(r.attacks),
    normal:  Number(r.normal),
  }));

  const pieData = byType.map(r => ({
    name:  r.attack_type || 'Unknown',
    value: Number(r.count),
  }));

  const srcData = topSrc.slice(0, 8).map(r => ({
    ip:    r.source_ip,
    count: Number(r.count),
  }));

  return (
    <div style={S.grid}>
      {/* Hourly Timeline */}
      <div style={S.card}>
        <h3 style={S.title}>Traffic Timeline (24h)</h3>
        <ResponsiveContainer width="100%" height={220}>
          <LineChart data={hourlyData} margin={{ top: 5, right: 20, left: -10, bottom: 5 }}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
            <XAxis dataKey="hour" tick={{ fill: '#64748b', fontSize: 10 }} interval="preserveStartEnd" />
            <YAxis tick={{ fill: '#64748b', fontSize: 10 }} />
            <Tooltip contentStyle={TOOLTIP} />
            <Legend wrapperStyle={{ fontSize: 12, color: '#94a3b8' }} />
            <Line type="monotone" dataKey="attacks" stroke="#ef4444" dot={false} strokeWidth={2} />
            <Line type="monotone" dataKey="normal"  stroke="#22c55e" dot={false} strokeWidth={2} />
          </LineChart>
        </ResponsiveContainer>
      </div>

      {/* Attack Type Pie */}
      <div style={S.card}>
        <h3 style={S.title}>Attack Type Distribution</h3>
        {pieData.length === 0 ? (
          <div style={S.empty}>No attack data yet</div>
        ) : (
          <ResponsiveContainer width="100%" height={220}>
            <PieChart>
              <Pie data={pieData} cx="50%" cy="50%" innerRadius={50} outerRadius={85}
                   dataKey="value" nameKey="name" paddingAngle={3}>
                {pieData.map((_, i) => (
                  <Cell key={i} fill={COLORS[i % COLORS.length]} />
                ))}
              </Pie>
              <Tooltip contentStyle={TOOLTIP} formatter={(v, n) => [v, n]} />
              <Legend wrapperStyle={{ fontSize: 11, color: '#94a3b8' }} />
            </PieChart>
          </ResponsiveContainer>
        )}
      </div>

      {/* Top Attacking IPs */}
      <div style={{ ...S.card, gridColumn: '1 / -1' }}>
        <h3 style={S.title}>Top Attacking Source IPs</h3>
        {srcData.length === 0 ? (
          <div style={S.empty}>No attack source data yet</div>
        ) : (
          <ResponsiveContainer width="100%" height={200}>
            <BarChart data={srcData} margin={{ top: 5, right: 20, left: -10, bottom: 30 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
              <XAxis dataKey="ip" tick={{ fill: '#64748b', fontSize: 10 }} angle={-25} textAnchor="end" />
              <YAxis tick={{ fill: '#64748b', fontSize: 10 }} />
              <Tooltip contentStyle={TOOLTIP} />
              <Bar dataKey="count" fill="#ef4444" radius={[4, 4, 0, 0]} name="Attack Count" />
            </BarChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
}

const TOOLTIP = {
  background: '#1e293b',
  border: '1px solid #334155',
  borderRadius: 8,
  color: '#f1f5f9',
  fontSize: 12,
};

const S = {
  grid:  { display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16 },
  card:  { background: '#1e293b', border: '1px solid #334155', borderRadius: 12, padding: '18px 20px' },
  title: { color: '#94a3b8', fontSize: 12, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.07em', marginBottom: 14 },
  empty: { height: 200, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#475569', fontSize: 13 },
};
