import React, { useEffect, useState } from 'react';

const styles = {
  page: { padding: 24, maxWidth: 1400, margin: '0 auto' },
  h1: { margin: 0, fontSize: 28, color: '#22d3ee' },
  sub: { color: '#94a3b8', marginTop: 4 },
  row: { display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 16, marginTop: 16 },
  card: { background: '#111827', border: '1px solid #1f2937', borderRadius: 8, padding: 16 },
  table: { width: '100%', fontSize: 12, borderCollapse: 'collapse' },
  th: { textAlign: 'left', padding: '6px 8px', color: '#94a3b8', borderBottom: '1px solid #1f2937' },
  td: { padding: '6px 8px', borderBottom: '1px solid #111827', fontFamily: 'monospace' },
  alert: { background: '#7f1d1d', color: 'white', padding: 8, borderRadius: 4, marginBottom: 6, fontSize: 13 },
  input: { padding: 8, background: '#0b0f17', border: '1px solid #334155', color: '#e5e7eb', borderRadius: 4, width: '100%' },
};

export default function App() {
  const [packets, setPackets] = useState([]);
  const [flows, setFlows] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [filter, setFilter] = useState('');

  useEffect(() => {
    const ws = new WebSocket(`ws://${window.location.host}/ws/packets`);
    ws.onmessage = (e) => {
      const m = JSON.parse(e.data);
      if (m.type === 'packets') setPackets((p) => [...p, ...m.data].slice(-500));
    };
    const i = setInterval(async () => {
      const f = await fetch('/api/flows').then(r => r.json());
      setFlows(f.flows || []);
      const a = await fetch('/api/alerts').then(r => r.json());
      setAlerts(a.alerts || []);
    }, 2000);
    return () => { ws.close(); clearInterval(i); };
  }, []);

  const shown = packets.filter(p => !filter || JSON.stringify(p).includes(filter));

  return (
    <div style={styles.page}>
      <h1 style={styles.h1}>PacketSleuth</h1>
      <div style={styles.sub}>Live packet analyzer — {packets.length} packets seen</div>
      <input style={{ ...styles.input, marginTop: 12 }} placeholder='filter (e.g. "10.0.0.1" or "DNS")' value={filter} onChange={e => setFilter(e.target.value)} />
      <div style={styles.row}>
        <div style={styles.card}>
          <h3>Packets</h3>
          <table style={styles.table}>
            <thead><tr><th style={styles.th}>#</th><th style={styles.th}>Proto</th><th style={styles.th}>Src</th><th style={styles.th}>Dst</th><th style={styles.th}>Summary</th></tr></thead>
            <tbody>
              {shown.slice(-50).reverse().map(p => (
                <tr key={p.seq}>
                  <td style={styles.td}>{p.seq}</td>
                  <td style={styles.td}>{p.proto}</td>
                  <td style={styles.td}>{p.src}:{p.sport}</td>
                  <td style={styles.td}>{p.dst}:{p.dport}</td>
                  <td style={styles.td}>{p.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <div>
          <div style={styles.card}>
            <h3>Alerts</h3>
            {alerts.length === 0 && <div style={{ color: '#64748b' }}>No alerts yet.</div>}
            {alerts.slice(-20).reverse().map((a, i) => (
              <div key={i} style={styles.alert}><b>{a.type}</b> [{a.severity}] — {a.src || a.dst}{a.unique_ports ? ` (${a.unique_ports} ports)` : ''}</div>
            ))}
          </div>
          <div style={{ ...styles.card, marginTop: 16 }}>
            <h3>Top Flows</h3>
            <table style={styles.table}>
              <thead><tr><th style={styles.th}>Src</th><th style={styles.th}>Dst</th><th style={styles.th}>Pkts</th><th style={styles.th}>Bytes</th></tr></thead>
              <tbody>
                {flows.map((f, i) => (
                  <tr key={i}>
                    <td style={styles.td}>{f.src}:{f.sport}</td>
                    <td style={styles.td}>{f.dst}:{f.dport}</td>
                    <td style={styles.td}>{f.packets}</td>
                    <td style={styles.td}>{f.bytes}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}
