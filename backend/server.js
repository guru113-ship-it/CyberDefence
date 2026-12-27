const path = require('node:path');
require('dotenv').config({path:path.join(__dirname, '../.demo.env')});
const express = require('express');
const http = require('node:http');
const { Server } = require('socket.io');
const helmet = require('helmet');
const { MongoClient } = require('mongoose').mongo;
const { protect, allowed } = require('./services/access');
const { project } = require('./services/liveStore');

const AI = process.env.AI_SERVICE_URL || 'http://127.0.0.1:8000';
process.env.AI_SERVICE_URL = AI;
const client = new MongoClient(process.env.MONGO_URI || 'mongodb://127.0.0.1:27018/cyberdefense',
  {serverSelectionTimeoutMS:1200, connectTimeoutMS:1200, socketTimeoutMS:3500});
const db = client.db();
const rows = db.collection('runtime_events');
const app = express();
const server = http.createServer(app);
const io = new Server(server, {allowRequest:(req,cb) => cb(null, allowed(req.headers.origin))});
app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:'1mb'}));
protect(app,io);

let connected = false;
let lastId;
let lastRevision;
let initialized = false;
const sent = new Map();

function broadcast(doc) {
  const data = project(doc);
  const id = data.event.event_id;
  const version = JSON.stringify(data.event);
  if (sent.get(id) === version) return;
  sent.set(id, version);
  if (sent.size > 10000) sent.delete(sent.keys().next().value);
  io.emit('runtime_event', data);
  console.info('Relayed', id, data.event.status);
}

// Non-overlapping polls. Stream every batch and reconcile changes to older IDs.
async function poll() {
  try {
    if (!initialized) {
      lastId = (await rows.findOne({}, {sort:{_id:-1}, projection:{_id:1}}))?._id;
      lastRevision = (await rows.findOne({updated_at:{$exists:true}}, {sort:{updated_at:-1}}))?.updated_at;
      initialized = true;
      io.emit('reconcile');
    }
    for await (const doc of rows.find(lastId ? {_id:{$gt:lastId}} : {}).sort({_id:1}).batchSize(100)) {
      broadcast(doc);
      lastId = doc._id;
    }
    const start = lastRevision;
    const revisions = rows.find({updated_at:start ? {$gte:start} : {$exists:true}}).sort({updated_at:1}).batchSize(100);
    for await (const doc of revisions) {
      if (doc.updated_at !== start || sent.has(doc.runtime_event_id)) broadcast(doc);
      lastRevision = doc.updated_at;
    }
    if (!connected) io.emit('reconcile');
    connected = true;
  } catch {
    if (connected) console.warn('MongoDB unavailable. Retrying.');
    connected = false;
  }
  setTimeout(poll, 900).unref();
}

app.get('/health',async (req,res) => {
  let ai = {};
  try {
    const response = await fetch(AI + '/health',{signal:AbortSignal.timeout(2500)});
    ai = await response.json();
  } catch { /* distinguish AI process and storage availability */ }
  const ready = connected && ai.mongo_connected && ai.model_ready;
  res.status(ready ? 200 : 503).json({status:ready?'ready':'degraded',mongodb:connected?'connected':'disconnected',
    ai:ai.status || 'offline', demo:ai.demo, model_ready:ai.model_ready, rl_updates:ai.rl_updates,
    checkpoint:ai.checkpoint, checkpoint_loaded:ai.checkpoint_loaded});
});

app.get('/api/live', async (req, res) => {
  const validation = {...require('./ctu47-results.json')};
  try {
    validation.live = require('./live-validation.json');
    validation.field = require('./field-validation.json');
  } catch { /* keep independent source status available during a model rebuild */ }
  try {
    const file = path.join(__dirname, '../.demo/live/snapshot.json');
    const data = JSON.parse(await require('node:fs/promises').readFile(file, 'utf8'));
    const age = Date.now()/1000 - data.updated;
    const status = !data.running ? 'stopped' : age >= 0 && age < 8 ? 'online' : 'stale';
    res.json({...data, status, validation});
  } catch (err) {
    res.status(err.code === 'ENOENT' ? 200 : 503).json({status:err.code === 'ENOENT' ? 'off' : 'unavailable', validation});
  }
});

app.use('/api/overview',require('./routes/overview'));
app.get(['/api/history','/api/logs','/api/alerts','/api/events','/api/attacks'], async (req,res) => {
  try {
    const limit = Math.max(1, Math.min(500,Number.parseInt(req.query.limit,10) || 300));
    const docs = await rows.find({}).sort({_id:-1}).limit(limit).toArray();
    const items = docs.map(project);
    if (req.path === '/api/history') return res.json({items});
    const alerts = items.map(i=>i.alert).filter(a=>a && (!req.query.severity || a.severity===req.query.severity));
    if (req.path === '/api/attacks') return res.json(alerts);
    const key = req.path.split('/').pop();
    const result = key === 'alerts' ? alerts : key === 'logs'
      ? items.map(i=>i.log).filter(l=>!req.query.level || l.level===req.query.level) : items.map(i=>i.event);
    res.json({[key]:result,total:result.length});
  } catch { res.status(503).json({error:'History temporarily unavailable'}); }
});

// Same-origin gateway. The browser never receives the upstream role key.
app.use('/ai', async (req,res) => {
  if (!/^\/api\/[a-zA-Z0-9_/-]+$/.test(req.path) || !['GET','POST'].includes(req.method)) return res.sendStatus(404);
  try {
    const response = await fetch(AI + req.url, {
      method:req.method, redirect:'error', signal:AbortSignal.timeout(30000),
      headers:{'Content-Type':'application/json',Authorization:'Bearer '+ process.env[req.actor.toUpperCase()+'_KEY']},
      body:req.method === 'POST' ? JSON.stringify(req.body || {}) : undefined,
    });
    res.status(response.status).type('application/json').send(await response.text());
  } catch { res.status(503).json({detail:'AI service unavailable'}); }
});
app.use(express.static(process.env.UI_DIR || path.join(__dirname,'../frontend/build')));
app.use((err,req,res,next) => res.status(err.status || 500).json({error:'Request failed'}));

const port = Number(process.env.PORT || 4000);
server.listen(port, process.env.BIND_HOST || '127.0.0.1', () => {
  console.info('Axiom demo listening on port',port);
  poll();
});
