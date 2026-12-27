import React, { useEffect, useState } from 'react';
import { fetchHoneypotStats, fetchHoneypotCaptures } from '../utils/api';

export default function HoneypotPanel({ events }) {
  const [error, setError] = useState(false);
  const [stats, setStats] = useState(null);
  const [captures, setCaptures] = useState([]);

  useEffect(() => {
    const refresh = () => Promise.all([fetchHoneypotStats(), fetchHoneypotCaptures()])
      .then(([s, c]) => { setError(false); setStats(s); setCaptures(c.captures || []); })
      .catch(() => setError(true));
    refresh();
    const timer=setInterval(refresh,6000);
    return ()=>clearInterval(timer);
  }, []);

  const allCaptures = [...events, ...captures].slice(0, 50);

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
      {stats && (
        <div style={{ display:'grid', gridTemplateColumns:'repeat(4,1fr)', gap:10 }}>
          {[
            { label:'RECENT EVENTS', value: stats.total_captures, color:'#8b5cf6' },
            { label:'UNIQUE IPs',     value: stats.unique_ips, color:'#ef4444' },
            { label:'SYNTHETIC',      value: captures.filter(c=>c.country==='Synthetic').length, color:'#f59e0b' },
            { label:'SOURCE', value:'Derived', color:'#06b6d4' },
          ].map(({ label, value, color }) => (
            <div key={label} className="cyber-panel" style={{ padding:'12px 16px' }}>
              <div style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#38bdf8', marginBottom:4 }}>{label}</div>
              <div style={{ fontFamily:'Orbitron', fontSize:24, color, fontWeight:900, filter:`drop-shadow(0 0 6px ${color})` }}>{value ?? '—'}</div>
            </div>
          ))}
        </div>
      )}

      <div className="cyber-panel" style={{ padding:'14px 18px' }}>
        <div style={{ fontFamily:'Orbitron', fontSize:10, color:'#8b5cf6', marginBottom:12 }}>🍯 DERIVED HONEYPOT EVENTS · NO LISTENER</div>
        {error && <div role="alert">Data unavailable. Any prior results are stale.</div>}
        <div style={{ overflowY:'auto', maxHeight:500 }}>
          <table className="cyber-table" style={{ width:'100%' }}>
            <thead>
              <tr>
                <th>TIME</th><th>ATTACKER IP</th><th>ORIGIN</th><th>SERVICE</th><th>CLASSIFICATION</th><th>THREAT</th>
              </tr>
            </thead>
            <tbody>
              {allCaptures.map((c, i) => (
                <tr key={c.capture_id||i} style={{ animation: i===0?'countUp 0.3s ease-out':'none' }}>
                  <td style={{ fontFamily:"'Share Tech Mono'", fontSize:10 }}>
                    {new Date(c.timestamp).toLocaleTimeString('en-US',{hour12:false})}
                  </td>
                  <td style={{ fontFamily:"'Share Tech Mono'", fontSize:10, color:'#ef4444' }}>{c.attacker_ip}</td>
                  <td style={{ fontFamily:"'Share Tech Mono'", fontSize:10 }}>{c.country}</td>
                  <td style={{ fontFamily:"'Share Tech Mono'", fontSize:10, color:'#8b5cf6' }}>{c.service?.toUpperCase()}</td>
                  <td style={{ fontFamily:'Orbitron', fontSize:11 }}>{c.commands || c.commands_executed || '—'}</td>
                  <td><span className={"badge badge-"+c.severity}>{c.severity?.toUpperCase()}</span></td>
                </tr>
              ))}
              {!allCaptures.length && (
                <tr><td colSpan="6" style={{ textAlign:'center', padding:20, color:'#38bdf8', fontFamily:"'Share Tech Mono'", fontSize:11 }}>{error ? 'Unavailable' : !stats ? 'Loading…' : 'No matching service detections'}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
