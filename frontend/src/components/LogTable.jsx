import { useState } from 'react';

const PAGE_SIZE = 20;

export default function LogTable({ logs, total, onPageChange, currentPage, onFilterChange }) {
  const [filter, setFilter] = useState('all');

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const handleFilter = (val) => {
    setFilter(val);
    onFilterChange(val === 'all' ? undefined : val);
  };

  return (
    <div style={S.wrapper}>
      {/* Toolbar */}
      <div style={S.toolbar}>
        <h3 style={S.title}>Intrusion Logs</h3>
        <div style={S.filters}>
          {['all', 'attack', 'normal'].map(f => (
            <button
              key={f}
              style={{ ...S.filterBtn, ...(filter === f ? S.filterActive : {}) }}
              onClick={() => handleFilter(f)}
            >
              {f === 'all' ? 'All' : f.charAt(0).toUpperCase() + f.slice(1)}
            </button>
          ))}
        </div>
        <span style={S.count}>{total.toLocaleString()} records</span>
      </div>

      {/* Table */}
      <div style={S.tableWrap}>
        <table style={S.table}>
          <thead>
            <tr>
              {['ID', 'Time', 'Source IP', 'Dest IP', 'Protocol', 'Service', 'Prediction', 'Attack Type', 'Confidence'].map(h => (
                <th key={h} style={S.th}>{h}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {logs.length === 0 ? (
              <tr>
                <td colSpan={9} style={S.emptyCell}>No logs found</td>
              </tr>
            ) : (
              logs.map(row => <LogRow key={row.id} row={row} />)
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      <div style={S.pagination}>
        <span style={S.pageInfo}>
          Page {currentPage} of {totalPages}
        </span>
        <div style={S.pageButtons}>
          <button
            style={{ ...S.pageBtn, opacity: currentPage <= 1 ? 0.4 : 1 }}
            disabled={currentPage <= 1}
            onClick={() => onPageChange(currentPage - 1)}
          >
            ← Prev
          </button>
          <button
            style={{ ...S.pageBtn, opacity: currentPage >= totalPages ? 0.4 : 1 }}
            disabled={currentPage >= totalPages}
            onClick={() => onPageChange(currentPage + 1)}
          >
            Next →
          </button>
        </div>
      </div>
    </div>
  );
}

function LogRow({ row }) {
  const isAttack = row.prediction === 'attack';
  return (
    <tr style={S.tr}>
      <td style={{ ...S.td, color: '#64748b' }}>#{row.id}</td>
      <td style={{ ...S.td, fontFamily: 'monospace', fontSize: 11 }}>{fmtDate(row.timestamp)}</td>
      <td style={{ ...S.td, fontFamily: 'monospace', fontSize: 12 }}>{row.source_ip}</td>
      <td style={{ ...S.td, fontFamily: 'monospace', fontSize: 12 }}>{row.destination_ip}</td>
      <td style={{ ...S.td }}>
        <span style={{ ...S.badge, background: '#0f172a', color: '#94a3b8' }}>
          {row.protocol?.toUpperCase()}
        </span>
      </td>
      <td style={S.td}>{row.service}</td>
      <td style={S.td}>
        <span style={{
          ...S.badge,
          background: isAttack ? 'rgba(239,68,68,0.12)' : 'rgba(34,197,94,0.1)',
          color:      isAttack ? '#fca5a5'               : '#86efac',
        }}>
          {isAttack ? '🚨 Attack' : '✅ Normal'}
        </span>
      </td>
      <td style={S.td}>
        {row.attack_type
          ? <span style={{ ...S.badge, background: 'rgba(245,158,11,0.1)', color: '#fbbf24' }}>{row.attack_type}</span>
          : <span style={{ color: '#334155' }}>—</span>
        }
      </td>
      <td style={{ ...S.td, color: '#64748b' }}>
        {row.confidence != null ? `${(row.confidence * 100).toFixed(1)}%` : '—'}
      </td>
    </tr>
  );
}

const fmtDate = (iso) => {
  if (!iso) return '—';
  return new Date(iso).toLocaleString('en-US', {
    month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
  });
};

const S = {
  wrapper:     { background: '#1e293b', border: '1px solid #334155', borderRadius: 12, overflow: 'hidden' },
  toolbar:     { display: 'flex', alignItems: 'center', gap: 12, padding: '14px 18px', borderBottom: '1px solid #334155', flexWrap: 'wrap' },
  title:       { color: '#f1f5f9', fontWeight: 600, fontSize: 14, marginRight: 'auto' },
  filters:     { display: 'flex', gap: 6 },
  filterBtn:   { padding: '4px 12px', fontSize: 12, background: 'none', border: '1px solid #334155', borderRadius: 6, color: '#64748b', cursor: 'pointer' },
  filterActive:{ background: '#3b82f6', borderColor: '#3b82f6', color: 'white' },
  count:       { fontSize: 12, color: '#475569' },
  tableWrap:   { overflowX: 'auto' },
  table:       { width: '100%', borderCollapse: 'collapse', fontSize: 13 },
  th:          { padding: '10px 14px', textAlign: 'left', color: '#64748b', fontSize: 11, fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.05em', background: '#0f172a', borderBottom: '1px solid #1e293b', whiteSpace: 'nowrap' },
  tr:          { borderBottom: '1px solid rgba(51,65,85,0.4)' },
  td:          { padding: '10px 14px', color: '#cbd5e1', whiteSpace: 'nowrap' },
  badge:       { padding: '2px 8px', borderRadius: 4, fontSize: 11, fontWeight: 600 },
  emptyCell:   { padding: 40, textAlign: 'center', color: '#475569' },
  pagination:  { display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: '12px 18px', borderTop: '1px solid #334155' },
  pageInfo:    { color: '#64748b', fontSize: 12 },
  pageButtons: { display: 'flex', gap: 8 },
  pageBtn:     { padding: '5px 14px', fontSize: 12, background: '#0f172a', border: '1px solid #334155', borderRadius: 6, color: '#94a3b8', cursor: 'pointer' },
};
