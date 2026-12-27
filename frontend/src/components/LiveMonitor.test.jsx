import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import LiveMonitor from './LiveMonitor';

test('separate live evidence, coverage and stale state', () => {
  const data = {status:'online',updated:123,started:120,tcp:'reading',defender:'reading',logons:'unavailable',
    alerts:[{title:'Connection burst',score:55,reason:'50 connections',peer:'192.0.2.1',time:123,first:122,source:'Inbound TCP',hits:1}]};
  const page = renderToStaticMarkup(<LiveMonitor data={data}/>);
  expect(page).toContain('PARTIAL COVERAGE');
  expect(page).toContain('55/100');
  expect(page).toContain('50 connections');
  const stale = renderToStaticMarkup(<LiveMonitor data={{...data,status:'stale'}}/>);
  expect(stale).toContain('historical');
  expect(stale).not.toContain('reading');
});

test('live ML and simulation results have separate labels', () => {
  const stats = {tp:8,tn:5,fp:1,fn:1,precision:0.89,recall:0.89,f1:0.89};
  const test = {normal:6,botnet:9,model:stats,combined:stats,rules:stats,poll_estimate:{botnet:4,combined:stats}};
  const data = {status:'online',updated:123,started:120,tcp:'reading',logons:'reading',defender:'reading',
    ml:'ready',scored:42,flagged:2,validation:{ensemble:stats,live:{threshold:0.8,fitted:100,tests:{47:test}}}};
  const page = renderToStaticMarkup(<LiveMonitor data={data}/>);
  expect(page).toContain('42 / 2');
  expect(page).toContain('Live ensemble');
  expect(page).toContain('Original ensemble');
  expect(page).not.toContain('PARTIAL COVERAGE');
});

test('shows per-source confusion counts and the experimental model status', () => {
  const stats = {tp:2,tn:10,fp:1,fn:8,precision:0.67,recall:0.2,accuracy:0.57};
  const result = {model:stats,combined:stats,rules:stats,anomaly:stats,families:{Example:{detected:2,total:10}}};
  const field = {winner:'Example model',training:{train:{rows:100}},benchmark:{},tests:{'UNSW-late':result}};
  const data = {status:'online',field:{mode:'evaluation',name:'Example model'},validation:{field}};
  const page = renderToStaticMarkup(<LiveMonitor data={data}/>);
  expect(page).toContain('Evaluation only');
  expect(page).toContain('Example 2/10');
  expect(page).toContain('Targets unmet');
});
