import axios from 'axios';

const BACKEND = axios.create({ baseURL: '' });
const AI      = axios.create({ baseURL: '/ai' });

export const fetchOverviewSummary  = (range = '24h') =>
  BACKEND.get('/api/overview/summary', { params: { range }, timeout: 10000 }).then(r => r.data);

export const fetchRLStats        = ()  => AI.get('/api/rl/stats').then(r => r.data);
export const fetchTrustScores    = ()  => AI.get('/api/trust/scores').then(r => r.data);
export const fetchHoneypotStats  = ()  => AI.get('/api/honeypot/stats').then(r => r.data);
export const fetchHoneypotCaptures=()  => AI.get('/api/honeypot/captures').then(r => r.data);
export const fetchLateralGraph   = ()  => AI.get('/api/lateral/graph').then(r => r.data);
export const fetchRedTeamScenarios=()  => AI.get('/api/redteam/scenarios').then(r => r.data);
export const runRedTeamSim       = ()  => AI.get('/api/redteam/simulate').then(r => r.data);
export const runCampaign         = ()  => AI.post('/api/redteam/run-campaign').then(r => r.data);
export const fetchNetworkTopology= ()  => AI.get('/api/data/network-topology').then(r => r.data);
export const fetchModel = () => AI.get('/api/v1/model/metrics').then(r=>r.data);
export const resolveIncident = id => AI.post('/api/v1/incidents/'+encodeURIComponent(id)+'/resolve');
export const submitScenario = flow =>
  AI.post('/api/v1/simulation/trigger', flow, { timeout: 30000 }).then(r => r.data);

export const addFixture = id => AI.post('/api/v1/simulation/trigger', {
  sensor_event_id:id, src_ip:'192.0.2.10', dst_ip:'198.51.100.10', dst_port:443,
  protocol:'TCP', attack_type:'port_scan', severity:'high', target_service:'honeypot-demo',
  target_label:'Synthetic web asset', source_zone:'external', target_zone:'dmz'
}).then(r=>r.data);

export default { BACKEND, AI };
