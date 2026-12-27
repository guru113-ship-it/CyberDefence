import React, { useEffect, useState } from 'react';
import { fetchTrustScores } from '../utils/api';

const RISK_COLOR = { low:'#10b981', medium:'#06b6d4', high:'#f59e0b', critical:'#ef4444' };

export default function TrustPanel() {
  const [users, setUsers] = useState(null);

  const [error,setError] = useState(false);
  useEffect(() => {
    const refresh = () => fetchTrustScores().then(d => {setError(false);setUsers(d.users || []);}).catch(() => setError(true));
    refresh(); const timer=setInterval(refresh,6000); return ()=>clearInterval(timer);
  }, []);

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
      <div className="cyber-panel" style={{ padding:'14px 18px' }}>
        <div style={{ fontFamily:'Orbitron', fontSize:10, color:'#06b6d4', marginBottom:14 }}>DERIVED ASSET TRUST · ESTIMATES</div>
        <div style={{ display:'grid', gridTemplateColumns:'repeat(auto-fill,minmax(280px,1fr))', gap:12 }}>
          {error && <div role="alert">Trust estimates unavailable. Data may be stale.</div>}
          {users?.map((user, i) => {
            const c = RISK_COLOR[user.risk_level] || '#06b6d4';
            const pct = Math.round((user.trust_score || 0) * 100);
            return (
              <div key={user.user_id} style={{ padding:'14px 16px', background:'rgba(0,38,61,0.7)', border:`1px solid ${c}30`, borderRadius:3 }}>
                <div style={{ display:'flex', justifyContent:'space-between', marginBottom:10 }}>
                  <div>
                    <div style={{ fontFamily:'Orbitron', fontSize:12, color:'#e0f2fe', fontWeight:700 }}>{user.user_id}</div>
                    <div style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#38bdf8', marginTop:2 }}>
                      Inbound detections: {user.violations} | Last alert: {user.last_seen ? new Date(user.last_seen).toLocaleTimeString('en-US',{hour12:false}) : '—'}
                    </div>
                  </div>
                  <span className={`badge badge-${user.risk_level}`}>{user.risk_level?.toUpperCase()}</span>
                </div>
                <div style={{ marginBottom:6 }}>
                  <div style={{ display:'flex', justifyContent:'space-between', marginBottom:4 }}>
                    <span style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#7dd3fc' }}>TRUST SCORE</span>
                    <span style={{ fontFamily:'Orbitron', fontSize:14, color: c, fontWeight:900 }}>{pct}%</span>
                  </div>
                  <div style={{ height:6, background:'rgba(14,77,107,0.4)', borderRadius:3 }}>
                    <div style={{ height:6, width:`${pct}%`, background:`linear-gradient(90deg, ${c}, ${c}88)`, borderRadius:3, boxShadow:`0 0 6px ${c}`, transition:'width 0.5s ease' }} />
                  </div>
                </div>
                {user.events?.slice(-3).map((ev, j) => (
                  <div key={j} style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#38bdf8', marginTop:3 }}>
                    › {ev.action} @ {new Date(ev.ts).toLocaleTimeString('en-US',{hour12:false})}
                  </div>
                ))}
              </div>
            );
          })}
          {!error && !users?.length && (
            <div style={{ gridColumn:'1/-1', textAlign:'center', padding:40, color:'#38bdf8', fontFamily:"'Share Tech Mono'" }}>
              {users ? 'No assets observed yet.' : 'Loading trust scores…'}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
