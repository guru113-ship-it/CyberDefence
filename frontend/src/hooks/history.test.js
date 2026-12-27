import { mergeRows } from './useSocket';

test('a delayed history response cannot reopen a resolved alert', () => {
  const first = {alert_id:'a',updated_at:'2026-11-01',status:'active'};
  const second = {...first,updated_at:'2026-11-02',status:'resolved'};
  const live = mergeRows([first],[second,second],'alert_id',100);
  expect(mergeRows(live,[first],'alert_id',100)).toEqual([second]);
});

test('history and reconnect keep only one log per ID', () => {
  const items = Array.from({length:250},(_,i)=>({log_id:String(i),timestamp:new Date(i).toISOString()}));
  const logs = mergeRows(items,items,'log_id',200);
  expect(logs).toHaveLength(200);
  expect(logs[0].log_id).toBe('249');
});
