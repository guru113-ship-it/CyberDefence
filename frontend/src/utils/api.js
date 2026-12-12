import axios from 'axios';

const BACKEND = axios.create({ baseURL: process.env.REACT_APP_BACKEND_URL || 'http://localhost:4000' });
const AI      = axios.create({ baseURL: process.env.REACT_APP_AI_URL      || 'http://localhost:8000' });

export const fetchDashboardStats   = ()      => BACKEND.get('/api/dashboard/stats').then(r => r.data);
export const fetchDashboardTimeline= ()      => BACKEND.get('/api/dashboard/timeline').then(r => r.data);
export const fetchGeoAttacks       = ()      => BACKEND.get('/api/dashboard/geo-attacks').then(r => r.data);
export const fetchOverviewSummary  = (range = '24h') =>
  BACKEND.get('/api/overview/summary', { params: { range }, timeout: 10000 }).then(r => r.data);

export const fetchLogs  = (limit = 100) => BACKEND.get(`/api/logs?limit=${limit}`).then(r => r.data);
export const clearLogs  = ()            => BACKEND.delete('/api/logs').then(r => r.data);

export const fetchAlerts = (severity)  => BACKEND.get(`/api/alerts${severity ? `?severity=${severity}` : ''}`).then(r => r.data);
export const updateAlert = (id, body)  => BACKEND.patch(`/api/alerts/${id}`, body).then(r => r.data);

export const verifyAccess = (body)     => BACKEND.post('/api/zerotrust/verify', body).then(r => r.data);
export const fetchSessions= ()         => BACKEND.get('/api/zerotrust/sessions').then(r => r.data);
export const revokeSessions=(uid)      => BACKEND.post('/api/zerotrust/revoke', { user_id: uid }).then(r => r.data);

export const fetchRLStats        = ()  => AI.get('/api/rl/stats').then(r => r.data);
export const fetchTrustScores    = ()  => AI.get('/api/trust/scores').then(r => r.data);
export const fetchHoneypotStats  = ()  => AI.get('/api/honeypot/stats').then(r => r.data);
export const fetchHoneypotCaptures=()  => AI.get('/api/honeypot/captures').then(r => r.data);
export const fetchLateralGraph   = ()  => AI.get('/api/lateral/graph').then(r => r.data);
export const fetchRedTeamScenarios=()  => AI.get('/api/redteam/scenarios').then(r => r.data);
export const runRedTeamSim       = ()  => AI.get('/api/redteam/simulate').then(r => r.data);
export const runCampaign         = ()  => AI.post('/api/redteam/run-campaign').then(r => r.data);
export const fetchNetworkTopology= ()  => AI.get('/api/data/network-topology').then(r => r.data);
export const fetchQTable         = ()  => AI.get('/api/rl/q-table').then(r => r.data);

export default { BACKEND, AI };
