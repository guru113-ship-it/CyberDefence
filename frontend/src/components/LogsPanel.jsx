import React, { useState } from 'react';

const LEVEL_COLOR = { CRITICAL:'#ef4444', HIGH:'#f59e0b', WARN:'#f97316', INFO:'#06b6d4' };

export default function LogsPanel({ logs }) {
  const [filter, setFilter] = useState('ALL');
  const levels = ['ALL','CRITICAL','HIGH','WARN','INFO'];
  const filtered = filter === 'ALL' ? logs : logs.filter(l => l.level === filter);

  return (
    <div className="cyber-panel" style={{ height: '100%', display:'flex', flexDirection:'column', padding:'14px 18px' }}>
      <div style={{ display:'flex', alignItems:'center', justifyContent:'space-between', marginBottom:12 }}>
        <span style={{ fontFamily:'Orbitron', fontSize:10, color:'#06b6d4', letterSpacing:'0.1em' }}>LIVE LOG STREAM</span>
        <div style={{ display:'flex', gap:6 }}>
          {levels.map(l => (
            <button key={l} onClick={() => setFilter(l)}
              className="btn-cyber"
              style={{ padding:'3px 10px', fontSize:9, borderColor: filter===l ? '#06b6d4' : 'rgba(14,77,107,0.5)',
                background: filter===l ? 'rgba(6,182,212,0.15)' : 'transparent', color: filter===l ? '#06b6d4' : '#38bdf8' }}>
              {l}
            </button>
          ))}
        </div>
      </div>
      <div style={{ fontFamily:"'Share Tech Mono'", fontSize:11, flex:1, overflowY:'auto' }}>
        {filtered.slice(0,200).map((log, i) => (
          <div key={log.log_id||i} style={{
            display:'flex', gap:10, padding:'4px 6px', borderBottom:'1px solid rgba(14,77,107,0.15)',
            background: i===0 ? 'rgba(6,182,212,0.04)' : 'transparent',
            animation: i===0 ? 'countUp 0.2s ease-out' : 'none',
          }}>
            <span style={{ color:'#38bdf8', flexShrink:0, fontSize:10 }}>
              {new Date(log.timestamp).toLocaleTimeString('en-US',{hour12:false})}
            </span>
            <span style={{ color: LEVEL_COLOR[log.level]||'#06b6d4', flexShrink:0, minWidth:58, fontSize:10, fontWeight:700 }}>
              [{log.level||'INFO'}]
            </span>
            <span style={{ color:'#7dd3fc', wordBreak:'break-all' }}>{log.message}</span>
          </div>
        ))}
        {!filtered.length && (
          <div style={{ textAlign:'center', padding:40, color:'#38bdf8' }}>Awaiting log data...</div>
        )}
      </div>
      <div style={{ marginTop:8, display:'flex', justifyContent:'space-between' }}>
        <span style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#1e4d6b' }}>
          {filtered.length} entries | Auto-scroll enabled
        </span>
        <span style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#10b981' }}>● STREAMING LIVE</span>
      </div>
    </div>
  );
}
