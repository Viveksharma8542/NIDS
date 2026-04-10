import { useEffect, useRef, useState, useCallback } from 'react';

const WS_URL = import.meta.env.VITE_WS_URL || 'ws://localhost:3001/ws';
const MAX_ALERTS = 100;
const RECONNECT_DELAY_MS = 3000;
const MAX_RECONNECTS = 10;

export function useNIDSSocket() {
  const [alerts, setAlerts]         = useState([]);
  const [status, setStatus]         = useState('connecting'); // connecting | open | closed | error
  const [reconnectCount, setRC]     = useState(0);
  const wsRef    = useRef(null);
  const timerRef = useRef(null);
  const rcRef    = useRef(0);

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return;

    setStatus('connecting');
    const ws = new WebSocket(WS_URL);
    wsRef.current = ws;

    ws.onopen = () => {
      setStatus('open');
      rcRef.current = 0;
      setRC(0);
    };

    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'ATTACK_DETECTED' || msg.type === 'NORMAL_TRAFFIC') {
          setAlerts(prev => [
            { ...msg, id: msg.data?.id || Date.now(), receivedAt: new Date().toISOString() },
            ...prev.slice(0, MAX_ALERTS - 1),
          ]);
        }
      } catch (_) {}
    };

    ws.onerror = () => setStatus('error');

    ws.onclose = () => {
      setStatus('closed');
      if (rcRef.current < MAX_RECONNECTS) {
        timerRef.current = setTimeout(() => {
          rcRef.current++;
          setRC(rcRef.current);
          connect();
        }, RECONNECT_DELAY_MS);
      }
    };
  }, []);

  useEffect(() => {
    connect();
    return () => {
      clearTimeout(timerRef.current);
      wsRef.current?.close();
    };
  }, [connect]);

  const clearAlerts = useCallback(() => setAlerts([]), []);

  return { alerts, status, reconnectCount, clearAlerts };
}
