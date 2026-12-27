import React, { useState } from 'react';

export default function Login({ onLogin }) {
  const [error, setError] = useState('');
  async function submit(e) {
    e.preventDefault();
    const key = e.target.elements.key.value.trim();
    try {
      const r = await fetch('/api/session', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({key})});
      if (r.ok) return onLogin((await r.json()).role);
      setError(r.status===429 ? 'Too many attempts. Try again in a minute.' : 'Sign-in failed. Check your local key.');
    } catch { setError('Cannot reach the dashboard service.'); }
  }
  return <main className="app-root hex-grid" style={{display:'grid',placeItems:'center',minHeight:'100vh'}}>
    <form onSubmit={submit} className="cyber-panel" style={{padding:30,width:'min(420px,92vw)',display:'grid',gap:18,color:'#7dd3fc'}}>
      <h1 style={{fontFamily:'Orbitron',fontSize:20,color:'#06b6d4'}}>AXIOM DEFENSE</h1>
      <label htmlFor="key">Local demo · Enter your administrator or viewer key</label>
      <input id="key" type="password" name="key" autoComplete="current-password" required
        style={{background:'#020914',color:'#e0f2fe',border:'1px solid #07536a',padding:10}} />
      <button className="btn-cyber" type="submit">SIGN IN</button>
      {error && <span role="alert">{error}</span>}
    </form>
  </main>;
}
