import React, { useState, useEffect } from 'react';
import { addFixture, runRedTeamSim, runCampaign, fetchRedTeamScenarios } from '../utils/api';

import ScenarioBatch from './ScenarioBatch';

const STAGE_COLORS = { reconnaissance:'#38bdf8', initial_access:'#f59e0b', execution:'#f97316', lateral_movement:'#ef4444', exfiltration:'#dc2626' };

export default function RedTeamPanel({ events, admin }) {
  const [scenarios, setScenarios] = useState([]);
  const [campaign, setCampaign] = useState(null);
  const [simResult, setSimResult] = useState(null);
  const [notice, setNotice] = useState("");
  const [fixtureId, setFixtureId] = useState(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    fetchRedTeamScenarios().then(d => setScenarios(d.scenarios || [])).catch(() => {});
  }, []);

  const handleSimulate = async () => {
    setRunning(true);
    try {
      const result = await runRedTeamSim();
      setCampaign(null); setSimResult(result);
    } catch (e) {
      setSimResult({ error: 'AI service unavailable' });
    }
    setRunning(false);
  };

  const handleCampaign = async () => {
    setRunning(true);
    try {
      const result = await runCampaign();
      setCampaign(result);
    } catch (e) {
      setCampaign({ error: 'AI service unavailable' });
    }
    setRunning(false);
  };

  return (
    <div style={{ display:'flex', flexDirection:'column', gap:12 }}>
      <div className="cyber-panel" style={{ padding:'14px 18px', display:'flex', alignItems:'center', gap:16 }}>
        <span style={{ fontFamily:'Orbitron', fontSize:10, color:'#ef4444', letterSpacing:'0.1em' }}>RED TEAM · PREVIEWS</span>
        <button className="btn-cyber btn-cyber-red" onClick={handleSimulate} disabled={running}>
          {running ? 'RUNNING...' : 'PREVIEW SCENARIO'}
        </button>
        <button className="btn-cyber btn-cyber-red" onClick={handleCampaign} disabled={running || !admin}>
          {running ? 'RUNNING...' : 'PREVIEW CAMPAIGN'}
        </button>
        <span style={{ marginLeft:'auto', fontFamily:"'Share Tech Mono'", fontSize:10, color:'#38bdf8' }}>
          No network traffic
        </span>
      </div>

      {admin && <ScenarioBatch />}
      <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:12 }}>
        <div className="cyber-panel" style={{ padding:'14px 18px' }}>
          <div style={{ fontFamily:'Orbitron', fontSize:10, color:'#ef4444', marginBottom:10 }}>SYNTHETIC FIXTURE</div>
          <div style={{ maxHeight:350, overflowY:'auto' }}>
            {admin && <button className="btn-cyber btn-cyber-red" disabled={running} onClick={async()=>{
              setRunning(true);
              const id = fixtureId || crypto.randomUUID();
              setFixtureId(id);
              try {
                const result=await addFixture(id);
                setNotice("Synthetic alert · "+result.runtime_event_id+" · Proposed "+result.chosen_action+" · No enforcement");
                setFixtureId(null);
              } catch { setNotice("Fixture unconfirmed. Retry with the same ID."); }
              finally { setRunning(false); }
            }}>ADD SYNTHETIC INCIDENT</button>}
            <p role="status" style={{color:'#c084fc'}}>{notice || campaign?.error || simResult?.error}</p>
            {events.slice(0,20).map((ev, i) => (
              <div key={ev.attack_id||i} style={{
                padding:'8px 10px', marginBottom:6, borderRadius:3,
                background: 'rgba(239,68,68,0.05)', border:'1px solid rgba(239,68,68,0.2)',
                borderLeft:`3px solid ${STAGE_COLORS[ev.stage]||'#ef4444'}`,
                animation: i===0?'countUp 0.3s ease-out':'none',
              }}>
                <div style={{ display:'flex', justifyContent:'space-between', marginBottom:4 }}>
                  <span style={{ fontFamily:'Orbitron', fontSize:9, color:'#ef4444' }}>
                    {ev.attack_type?.replace(/_/g,' ').toUpperCase()}
                  </span>
                  <span style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color: STAGE_COLORS[ev.stage]||'#38bdf8' }}>
                    {ev.stage?.toUpperCase()}
                  </span>
                </div>
                <div style={{ fontFamily:"'Share Tech Mono'", fontSize:10, color:'#7dd3fc' }}>
                  {ev.src_ip} → {ev.dst_ip}
                </div>
                <div style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#38bdf8', marginTop:3 }}>
                  {ev.country} | {new Date(ev.timestamp).toLocaleTimeString('en-US',{hour12:false})}
                </div>
              </div>
            ))}
            {!events.length && <div style={{ textAlign:'center', padding:20, color:'#38bdf8', fontFamily:"'Share Tech Mono'", fontSize:11 }}>Preview buttons only describe scenarios.</div>}
          </div>
        </div>

        <div className="cyber-panel" style={{ padding:'14px 18px' }}>
          <div style={{ fontFamily:'Orbitron', fontSize:10, color:'#ef4444', marginBottom:10 }}>
            {campaign ? 'APT CAMPAIGN DETAILS' : simResult ? 'SIMULATION RESULT' : 'ATTACK SCENARIOS'}
          </div>
          {campaign && !campaign.error && (
            <div>
              <div style={{ marginBottom:10 }}>
                <span style={{ fontFamily:"'Share Tech Mono'", fontSize:10, color:'#38bdf8' }}>Threat Actor: </span>
                <span style={{ fontFamily:'Orbitron', fontSize:11, color:'#ef4444' }}>{campaign.threat_actor}</span>
              </div>
              <div style={{ marginBottom:10 }}>
                <span style={{ fontFamily:"'Share Tech Mono'", fontSize:10, color:'#38bdf8' }}>Motivation: {campaign.motivation}</span>
              </div>
              {campaign.stages?.map(stage => (
                <div key={stage.stage} style={{ marginBottom:6, padding:'6px 8px', background:'rgba(239,68,68,0.05)', border:'1px solid rgba(239,68,68,0.15)', borderRadius:2 }}>
                  <div style={{ display:'flex', gap:8, marginBottom:2 }}>
                    <span style={{ fontFamily:'Orbitron', fontSize:9, color:'#ef4444' }}>STAGE {stage.stage}</span>
                    <span style={{ fontFamily:'Orbitron', fontSize:9, color:'#f59e0b' }}>{stage.name?.toUpperCase()}</span>
                  </div>
                  <div style={{ fontFamily:"'Share Tech Mono'", fontSize:9, color:'#7dd3fc' }}>{stage.description}</div>
                </div>
              ))}
            </div>
          )}
          {simResult && !simResult.error && !campaign && (
            <div>
              <div style={{ display:'grid', gridTemplateColumns:'1fr 1fr', gap:8, marginBottom:10 }}>
                {[['Type', simResult.attack_type?.replace(/_/g,' ')], ['Severity', simResult.severity],
                  ['SRC', simResult.src_ip], ['DST', simResult.dst_ip],
                  ['MITRE', simResult.mitre_id], ['Duration', `${simResult.duration_seconds}s`]
                ].map(([k,v]) => (
                  <div key={k} style={{ padding:'5px 8px', background:'rgba(6,182,212,0.05)', border:'1px solid rgba(14,77,107,0.3)', borderRadius:2 }}>
                    <div style={{ fontFamily:"'Share Tech Mono'", fontSize:8, color:'#38bdf8' }}>{k}</div>
                    <div style={{ fontFamily:'Orbitron', fontSize:10, color:'#e0f2fe' }}>{v}</div>
                  </div>
                ))}
              </div>
              <div style={{ fontFamily:"'Share Tech Mono'", fontSize:10, color:'#7dd3fc' }}>
                Indicators: {simResult.indicators?.join(', ')}
              </div>
            </div>
          )}
          {!campaign && !simResult && (
            <div style={{ display:'flex', flexDirection:'column', gap:6 }}>
              {scenarios.slice(0,8).map(s => (
                <div key={s.type} style={{ display:'flex', alignItems:'center', gap:8, padding:'6px 10px', background:'rgba(239,68,68,0.04)', border:'1px solid rgba(239,68,68,0.15)', borderRadius:2 }}>
                  <span className={`badge badge-${s.severity}`}>{s.severity}</span>
                  <span style={{ fontFamily:"'Share Tech Mono'", fontSize:10, color:'#7dd3fc', flex:1 }}>{s.type?.replace(/_/g,' ')}</span>
                  <span style={{ fontFamily:"'Share Tech Mono'", fontSize:8, color:'#38bdf8' }}>{s.mitre_id}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
