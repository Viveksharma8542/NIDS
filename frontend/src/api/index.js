import axios from 'axios';

const BASE = import.meta.env.VITE_API_URL || 'http://localhost:3001/api';

const api = axios.create({
  baseURL: BASE,
  timeout: 10000,
  headers: { 'Content-Type': 'application/json' },
});

// Attach token if present
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('nids_token');
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// ── Logs ──────────────────────────────────────────────────────────────────────
export const fetchLogs = (params = {}) =>
  api.get('/logs', { params }).then(r => r.data);

export const fetchStats = () =>
  api.get('/logs/stats').then(r => r.data);

// ── Analyze ───────────────────────────────────────────────────────────────────
export const analyzeSample = (payload) =>
  api.post('/analyze', payload).then(r => r.data);

// ── Health ────────────────────────────────────────────────────────────────────
export const fetchHealth = () =>
  api.get('/health').then(r => r.data).catch(() => ({ status: 'unreachable' }));

export default api;
