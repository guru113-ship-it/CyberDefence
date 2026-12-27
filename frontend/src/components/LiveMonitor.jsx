import React, { useEffect, useState } from 'react';
import './LiveMonitor.css';

export function useLiveMonitor() {
  const [data, setData] = useState({status:'connecting'});
  useEffect(() => {
    let timer, active = true;
    let controller;
    async function poll() {
      controller = new AbortController();
      const deadline = setTimeout(() => controller.abort(), 6000);
      try {
        const response = await fetch('/api/live', {signal: controller.signal, cache:'no-store'});
        if (!response.ok) throw new Error();
        const snapshot = await response.json();
        if (active) setData(snapshot);
      } catch {
        if (active) setData({status:'unavailable'});
      } finally {
        clearTimeout(deadline);
        if (active) timer = setTimeout(poll, 3000);
      }
    }
    poll();
    return () => { active = false; clearTimeout(timer); controller.abort(); };
  }, []);
  return data;
}

const percent = n => n == null ? '—' : (n*100).toFixed(2)+'%';
const time = n => new Date(n*1000).toLocaleString();

function FieldStatus({data}) {
  const {field:f,system:sys,dns} = data;
  if (!f || data.status !== 'online') return null;
  return <section className="cyber-panel">
    <h2>MULTI-DATASET MODEL · {f.name || 'UNAVAILABLE'}</h2>
    {f.mode === 'evaluation' && <p className="warn">Evaluation only · Scores and outliers below do not generate alerts. The original live ensemble and Windows rules remain separate.</p>}
    {f.mode === 'alerts' && <p>Additional alerts enabled</p>}
    {f.mode !== 'unavailable' && <>
      <p>Scored {f.scored} · Flagged {f.flagged} · Joint anomaly signals {f.anomalies} · Last batch {f.batch_ms ?? '—'} ms</p>
      {f.review != null && <p>Correlated review candidates · {f.review} flows · Hybrid review {f.hybrid ?? '—'}</p>}
      {f.sparse != null && <p>Low-volume flows {f.sparse} · Flagged {f.sparse_flags} · At most 10 connections from one source to one service port in 60 seconds</p>}
      {f.explanation && <p>Last flagged score {f.explained_score} · TreeSHAP contributions to {f.name==='Random forest'?'probability':'raw score'} · {f.explanation.join(' / ')}</p>}
      <p>Feature drift vs. normal training data · {f.drift?.join(', ') || (f.drift ? 'No large changes' : 'Waiting for 100 observations')}</p>
    </>}
    {sys && <p>CPU {sys.cpu ?? '—'}% · Memory {sys.ram ?? '—'}% · Received {sys.rx ?? '—'} B/s · Sent {sys.tx ?? '—'} B/s · UDP sockets {sys.udp ?? '—'} · Processes with remote sockets {sys.processes ?? '—'} · Most sockets per process {sys.busiest ?? '—'} · Longest observed TCP session {data.longest_seconds ?? '—'} s</p>}
    {sys?.pressure && <p className="warn">Sustained resource pressure. Check running applications.</p>}
    {dns && <p>DNS client log · {dns.status}{['reading','truncated'].includes(dns.status) && ' · '+dns.count+' events in 150s'}</p>}
  </section>;
}

function FieldValidation({report}) {
  const [selected, setSelected] = useState(report.tests['53'] ? '53' : 'UNSW-late');
  const result = report.tests[selected];
  if (!result) return null;
  const rows = [
    ['Hybrid review',result.hybrid],['Hybrid · low volume',result.hybrid_sparse],['Previous model',result.previous],['Retrained model',result.model],
    ['Previous · low volume',result.prior_sparse],['Retrained · low volume',result.sparse],
    ['Correlated review',result.correlated],['Review · low volume',result.correlated_sparse],['TCP rules',result.rules],['Model or rules',result.combined],
    ['Model or wide port spread',result.review],['Review or wide port spread',result.correlated_spread],['Joint anomaly',result.anomaly],
  ].filter(([,m])=>m);
  return <details className="cyber-panel">
    <summary>Multi-dataset validation · {report.winner} · {report.eligible?'Passed':'Targets unmet'}</summary>
    <p>{Object.values(report.training).reduce((sum,v)=>sum+v.rows,0).toLocaleString()} training observations · {report.sparse_threshold != null && <>Low-volume cutoff {report.sparse_threshold} · </>}Other cutoff {report.threshold} · Offline p95 inference {report.p95_ms} ms</p>
    <p>Calibration mean F1 · {Object.entries(report.benchmark).map(([key,v])=>key+' '+(v.mean_f1<0?'no eligible threshold':percent(v.mean_f1))).join(' / ')}</p>
    <label>Test set <select value={selected} onChange={e=>setSelected(e.target.value)}>
      {Object.keys(report.tests).map(k=><option key={k} value={k}>{/^[0-9]/.test(k)?'CTU '+k:k}</option>)}
    </select></label>
    <table>
      <thead><tr><th>Detector</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>False alarm rate</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th></tr></thead>
      <tbody>{rows.map(([name,m])=>
        <tr key={name}><td>{name}</td><td>{percent(m.accuracy)}</td><td>{percent(m.precision)}</td><td>{percent(m.recall)}</td><td>{percent(m.f1)}</td><td>{percent(m.false_positive_rate)}</td><td>{m.tp}</td><td>{m.fp}</td><td>{m.tn}</td><td>{m.fn}</td></tr>)}</tbody>
    </table>
    {result.correlated && <p>Correlated review combines rate-specific thresholds and recent repeated evidence on a source and service. Hybrid review adds wide port and non-web host spread. Both run in evaluation mode.</p>}
    {result.previous && <p>Low volume includes up to 10 connections per source and service port in 60 seconds. Both versions use the same replay rows. Wide port spread compares at least 32 ports on one host in 60 seconds. The review variant excludes the dynamic port range on the current flow.</p>}
    <p>Model detections by label · {Object.entries(result.families).map(([label,v])=>label+' '+v.detected+'/'+v.total).join(' / ')}</p>
    <p>These are offline flow counts. Poll estimates include visible rows only. CIC timestamps are coarse. The combined row compares this model with TCP rules and excludes the original ensemble.</p>
  </details>;
}

function Validation({report}) {
  const live = report.live;
  return <details className="cyber-panel">
    <summary>Original live ensemble · CTU validation</summary>
    {live && <p>Live ensemble · {live.fitted.toLocaleString()} training flows · threshold {live.threshold} · Training and threshold selection excluded both test captures.</p>}
    {Object.entries(live?.tests || {}).map(([id,test]) => <div key={id}>
      <p>Capture {id} · {test.botnet} botnet and {test.normal} normal flows</p>
      <table>
        <thead><tr><th>Detector</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>False positives</th><th>Missed</th></tr></thead>
        <tbody>{[['TCP rules',test.rules],['Live ensemble',test.model],['Combined',test.combined],
          ...(id==='47' ? [['Original ensemble', report.ensemble]] : [])].map(([name,m]) =>
          <tr key={name}><td>{name}</td><td>{percent((m.tp+m.tn)/(m.tp+m.tn+m.fp+m.fn))}</td><td>{percent(m.precision)}</td><td>{percent(m.recall)}</td><td>{percent(m.f1)}</td><td>{m.fp}</td><td>{m.fn}</td></tr>
        )}</tbody>
      </table>
      <p>Estimated combined detections out of {test.botnet} labeled botnet flows · {test.poll_estimate.combined.tp} at 1 s
        {test.live_poll_estimate && <> · {test.live_poll_estimate.combined.tp} at {live.poll_seconds} s ({test.live_poll_estimate.botnet} visible)</>}</p>
      {test.combined.recall < 0.5 && <p className="warn">Low coverage on this capture. Most botnet flows were missed.</p>}
    </div>)}
    <p>Full-flow replay before alert grouping. Brief connections can disappear between Windows polls. The sampling estimate uses recorded duration. A dash means no positive predictions.</p>
    <p>Source · Sebastian Garcia, Malware Capture Facility Project, CTU Prague</p>
  </details>;
}

export default function LiveMonitor({data, compact, onOpen}) {
  const {alerts = [], status, validation} = data;
  const online = status === 'online';
  const peak = alerts.reduce((n,a)=>Math.max(n,a.score),0);
  const partial = data.ml !== 'ready' || ['tcp','defender','logons'].some(k=>data[k] !== 'reading');
  return <div className="live-monitor">
    <section className="cyber-panel">
      <header>
        <h2>LIVE MONITOR</h2>
        <strong className={online && !partial ? 'ok' : 'warn'}>{status.toUpperCase()}{online && partial && ' · PARTIAL COVERAGE'}</strong>
        <span>{alerts.length} retained alerts · Peak risk {peak ? peak+'/100' : '—'}</span>
        {compact && <button className="btn-cyber" onClick={onOpen}>VIEW LIVE ALERTS</button>}
      </header>
      {compact && alerts.length > 0 && <p>Latest · {alerts[0].title} · {alerts[0].score}/100 · {time(alerts[0].time)}</p>}
      {!compact && <>
        {status === 'unavailable' && <p className="warn">Live API unavailable. Check your session and restart the updated dashboard server.</p>}
        {!online && status !== 'connecting' && <p>Monitoring is offline. Start scripts/live_monitor.py in a separate terminal or start the dashboard with --live. Any retained alerts are historical.</p>}
        {data.updated && <>
          <p>Last sample {time(data.updated)} · Session started {time(data.started)}</p>
          <div className="live-sources">
            {[['TCP sockets','tcp'],['Defender detections','defender'],['Failed sign-ins','logons']].map(([label,key]) =>
              <div key={key}>{label}<strong className={online && data[key]==='reading'?'ok':'warn'}>{online ? data[key] : 'offline'}</strong></div>
            )}
            <div>Live ML<strong className={online && data.ml==='ready'?'ok':'warn'}>{online ? data.ml || 'unavailable' : 'offline'}</strong></div>
            <div>ML scored / flagged<strong>{data.scored ?? '—'} / {data.flagged ?? '—'}</strong></div>
            <div>Current TCP sockets<strong>{online ? data.connections ?? '—' : '—'}</strong></div>
            <div>New TCP observations<strong>{data.observed}</strong></div>
          </div>
          {online && partial && <p className="warn">Some sources are limited. Check the model status and Windows log permissions. Other readable sources continue independently.</p>}
        </>}
        <p>Passive Windows monitoring · No loopback traffic, packet contents or automatic blocking. Simulation records stay separate.</p>
      </>}
    </section>
    {!compact && <>
      <FieldStatus data={data}/>
      {validation?.field && <FieldValidation report={validation.field}/>}
      <section className="cyber-panel">
        <h2>LIVE ALERTS</h2>
        <p>Latest 100 groups this session. Risk indicates review priority. Model scores are uncalibrated. Review the evidence before acting.</p>
        {alerts.length ? <table>
          <thead><tr><th>Last seen</th><th>Risk</th><th>Signal</th><th>Evidence</th><th>Peer</th></tr></thead>
          <tbody>{alerts.map(a=><tr key={[a.first,a.title,a.peer,a.source].join('|')}>
            <td>{time(a.time)}</td><td style={{color:a.score>=75?'#fb7185':'#fbbf24'}}>{a.score}/100</td>
            <td>{a.title}<br/>{a.source}</td><td>{a.reason} · {a.hits} signals</td><td>{a.peer}</td>
          </tr>)}</tbody>
        </table> : <p>{online ? 'No alerts recorded this session.' : 'No retained alerts available.'}</p>}
      </section>
      {validation && <Validation report={validation}/>}
    </>}
  </div>;
}
