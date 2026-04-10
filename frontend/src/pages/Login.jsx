import { useState } from 'react';
import { useNavigate } from 'react-router-dom';

// Demo credentials — replace with JWT auth in production
const USERS = { admin: 'admin123', analyst: 'analyst123' };

export default function Login() {
  const [form, setForm]   = useState({ username: '', password: '' });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const navigate = useNavigate();

  const handleChange = (e) =>
    setForm(prev => ({ ...prev, [e.target.name]: e.target.value }));

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    // Simulate async auth
    await new Promise(r => setTimeout(r, 400));

    if (USERS[form.username] === form.password) {
      localStorage.setItem('nids_token', btoa(form.username + ':' + Date.now()));
      localStorage.setItem('nids_user', form.username);
      navigate('/dashboard');
    } else {
      setError('Invalid username or password.');
    }
    setLoading(false);
  };

  return (
    <div style={S.page}>
      {/* Background grid */}
      <div style={S.grid} />

      <div style={S.card}>
        <div style={S.logo}>
          <span style={S.shield}>🛡️</span>
          <div>
            <h1 style={S.title}>NIDS Console</h1>
            <p style={S.sub}>Network Intrusion Detection System</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} style={S.form}>
          <label style={S.label}>Username</label>
          <input
            style={S.input}
            name="username"
            type="text"
            placeholder="admin"
            value={form.username}
            onChange={handleChange}
            autoComplete="username"
            required
          />

          <label style={S.label}>Password</label>
          <input
            style={S.input}
            name="password"
            type="password"
            placeholder="••••••••"
            value={form.password}
            onChange={handleChange}
            autoComplete="current-password"
            required
          />

          {error && <p style={S.error}>{error}</p>}

          <button style={{ ...S.btn, opacity: loading ? 0.7 : 1 }} type="submit" disabled={loading}>
            {loading ? 'Authenticating...' : 'Sign In →'}
          </button>
        </form>

        <p style={S.hint}>
          Demo credentials: <code style={S.code}>admin</code> / <code style={S.code}>admin123</code>
        </p>
      </div>
    </div>
  );
}

const S = {
  page:  { minHeight: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', background: '#0f172a', position: 'relative', overflow: 'hidden' },
  grid:  { position: 'absolute', inset: 0, backgroundImage: 'linear-gradient(rgba(51,65,85,0.3) 1px, transparent 1px), linear-gradient(90deg, rgba(51,65,85,0.3) 1px, transparent 1px)', backgroundSize: '40px 40px', pointerEvents: 'none' },
  card:  { position: 'relative', background: '#1e293b', border: '1px solid #334155', borderRadius: 16, padding: '40px 44px', width: 420, boxShadow: '0 25px 60px rgba(0,0,0,0.6)' },
  logo:  { display: 'flex', alignItems: 'center', gap: 14, marginBottom: 32 },
  shield:{ fontSize: 40 },
  title: { color: '#f1f5f9', fontSize: 22, fontWeight: 700, letterSpacing: '-0.5px' },
  sub:   { color: '#64748b', fontSize: 12, marginTop: 2 },
  form:  { display: 'flex', flexDirection: 'column', gap: 12 },
  label: { color: '#94a3b8', fontSize: 12, fontWeight: 600, letterSpacing: '0.05em', textTransform: 'uppercase' },
  input: { padding: '11px 14px', background: '#0f172a', border: '1px solid #334155', borderRadius: 8, color: '#f1f5f9', fontSize: 14, outline: 'none', transition: 'border-color 0.2s' },
  btn:   { marginTop: 8, padding: '12px', background: 'linear-gradient(135deg, #3b82f6, #2563eb)', color: 'white', border: 'none', borderRadius: 8, fontSize: 15, fontWeight: 600, cursor: 'pointer', letterSpacing: '-0.2px' },
  error: { color: '#f87171', fontSize: 13, padding: '8px 12px', background: 'rgba(239,68,68,0.1)', borderRadius: 6, border: '1px solid rgba(239,68,68,0.2)' },
  hint:  { textAlign: 'center', color: '#475569', fontSize: 12, marginTop: 20 },
  code:  { color: '#94a3b8', background: '#0f172a', padding: '1px 6px', borderRadius: 4 },
};
