const test = require('node:test');
const assert = require('node:assert/strict');
const {project} = require('../services/liveStore');
const {checkKey} = require('../services/access');
const {randomBytes} = require('node:crypto');
const record = {runtime_event_id:'rt-fixed', src_ip:'127.0.0.1', dst_ip:'127.0.0.1',
  observed_at:'2026-08-01T07:00:00Z', is_attack:false, attack_type:'normal'};

test('normal telemetry retains identity and never creates an incident',()=>{
  const item = project(record);
  assert.equal(item.alert,null);
  assert.equal(item.decision,null);
  assert.equal(item.log.log_id, record.runtime_event_id);
  assert.equal(item.event.timestamp,record.observed_at);
  assert.equal(item.log.level,'INFO');
  assert.deepEqual(item,project(record));
});

test('simulated isolation remains a proposal and updates reuse the same ID',()=>{
  const sample = {...record,is_attack:true,attack_type:'port_scan',provenance:'synthetic',
    proposed_action:'ISOLATE_NODE',outcome:'demo_proposal'};
  const item=project(sample);
  assert.equal(item.event.confirmed_block,false);
  assert.equal(item.alert.status,'active');
  assert.equal(item.alert.is_simulated,true);
  const resolved=project({...sample,system_state:'Resolved'});
  assert.equal(resolved.alert.alert_id,item.alert.alert_id);
  assert.equal(resolved.alert.status,'resolved');
});

test('legacy records need evidence for confirmed blocks',()=>{
  const legacy={...record,is_attack:true,action:'BLOCK_IP'};
  assert.equal(project(legacy).event.confirmed_block,false);
  assert.equal(project({...legacy,containment:{action:'BLOCK_IP',managed:true,command_applied:true}}).event.confirmed_block,true);
});

test('sensor cannot open a browser session',()=>{
  for(const role of ['ADMIN','VIEWER','SENSOR']) process.env[role+'_KEY']=randomBytes(32).toString('hex');
  assert.equal(checkKey(process.env.SENSOR_KEY),null);
  assert.equal(checkKey(''),null);
  assert.equal(checkKey(process.env.VIEWER_KEY),'viewer');
  assert.equal(checkKey(process.env.ADMIN_KEY),'admin');
});
