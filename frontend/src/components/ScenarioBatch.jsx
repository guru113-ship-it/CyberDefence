import React, { useEffect, useRef, useState } from 'react';
import { submitScenario } from '../utils/api';
import { batchSizes, makeBatch, scenarioNames } from '../utils/scenarios';
import './ScenarioBatch.css';

function Result({ sample, result }) {
  const { risk, ml_detection: detection, chosen_action, runtime_event_id } = result;
  const { flow } = sample;
  return (
    <tr>
      <td>{sample.name}</td>
      <td>{detection.attack_type.replace(/_/g, ' ')}</td>
      <td>{detection.severity}</td>
      <td>
        <details>
          <summary><strong>{(risk.score * 100).toFixed(1)}/100</strong> {risk.level} · Why?</summary>
          <div className="risk-detail">
            <p>{risk.explanation}</p>
            {risk.factors?.map(f => <div key={f.name}>{f.name} · {(100 * f.contribution).toFixed(1)} points</div>)}
            <p>{flow.connection_count} connections · {flow.duration}s · {flow.packet_size} bytes · entropy {flow.payload_entropy}</p>
            <div>{flow.src_ip} → {flow.dst_ip} · {runtime_event_id}</div>
          </div>
        </details>
      </td>
      <td>{chosen_action || 'None'}</td>
    </tr>
  );
}

export default function ScenarioBatch() {
  const [choice, setChoice] = useState('Mixed');
  const [count, setCount] = useState(8);
  const [rows, setRows] = useState([]);
  const [pending, setPending] = useState([]);
  const [running, setRunning] = useState(false);
  const [message, setMessage] = useState('');
  const stop = useRef(false);
  useEffect(() => () => { stop.current = true; }, []);

  async function run(queue) {
    stop.current = false;
    setRunning(true);
    setMessage('');
    setPending([]);
    let index = 0;
    try {
      for (; index < queue.length; index++) {
        if (stop.current) {
          setMessage('Stopped. Completed events remain in history.');
          return;
        }
        const sample = queue[index];
        const result = await submitScenario(sample.flow);
        setRows(previous => [...previous, {sample, result}]);
      }
      setMessage('Complete');
    } catch (error) {
      setPending(queue.slice(index));
      setMessage([401,403].includes(error.response?.status)
        ? 'Admin sign-in required.'
        : 'Event unconfirmed. Check the demo services and retry with the same event ID.');
    } finally {
      setRunning(false);
    }
  }

  return (
    <section className="cyber-panel scenario-batch">
      <h3>RANDOM SCENARIOS</h3>
      <p>Mixed draws all eight profiles before repeating. Synthetic events are saved in demo history. No attack traffic or enforcement.</p>
      <div className="scenario-controls">
        <label>Scenario
          <select disabled={running} value={choice} onChange={e => setChoice(e.target.value)}>
            {['Mixed', ...scenarioNames].map(name => <option key={name}>{name}</option>)}
          </select>
        </label>
        <label>Events
          <select disabled={running} value={count} onChange={e => setCount(Number(e.target.value))}>
            {batchSizes.map(n => <option key={n}>{n}</option>)}
          </select>
        </label>
        <button className="btn-cyber btn-cyber-red" disabled={running} onClick={() => {
          const queue = makeBatch(choice, count);
          setRows([]);
          run(queue);
        }}>GENERATE BATCH</button>
        {running && <button className="btn-cyber" onClick={() => { stop.current = true; }}>STOP AFTER CURRENT</button>}
        {!!pending.length && <button className="btn-cyber" onClick={() => run(pending)}>RETRY REMAINING ({pending.length})</button>}
        <span role="status">{running ? rows.length + ' / ' + count : message}</span>
      </div>
      {!!rows.length && <>
        <p>{rows.length} saved · {rows.filter(row => row.result.ml_detection.is_attack).length} flagged · Highest risk {Math.max(...rows.map(row => row.result.risk.score * 100)).toFixed(1)}/100</p>
        <div className="scenario-results">
          <table>
            <thead><tr><th>Generated profile</th><th>Detected as</th><th>Severity</th><th>Risk</th><th>Proposed action</th></tr></thead>
            <tbody>{rows.map(row => <Result key={row.sample.flow.sensor_event_id} {...row} />)}</tbody>
          </table>
        </div>
      </>}
    </section>
  );
}
