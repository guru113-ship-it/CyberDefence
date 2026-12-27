import React from 'react';
import { createRoot } from 'react-dom/client';
import { act } from 'react-dom/test-utils';
import { makeBatch, scenarioNames } from '../utils/scenarios';
import { submitScenario } from '../utils/api';
import ScenarioBatch from './ScenarioBatch';

jest.mock('../utils/api', () => ({submitScenario: jest.fn()}));

test('mixed cycles cover every profile without supplying the detector a category', () => {
  let id = 0;
  const batch = makeBatch('Mixed', 20, () => ++id);
  for (const offset of [0, 8]) {
    expect(batch.slice(offset, offset+8).map(s => s.name).sort()).toEqual([...scenarioNames].sort());
  }
  expect(new Set(batch.map(s => s.flow.sensor_event_id)).size).toBe(20);
  expect(batch.every(s => s.flow.attack_type === 'unknown')).toBe(true);
  expect(makeBatch('Port scan', 5, () => ++id).every(s => s.name === 'Port scan')).toBe(true);
  expect(() => makeBatch('Mixed', 21)).toThrow();
});

test('retry continues at the same event and displays service risk independently of confidence', async () => {
  const oldCrypto = Object.getOwnPropertyDescriptor(window, 'crypto');
  let id = 0;
  Object.defineProperty(window, 'crypto', {configurable:true, value:{randomUUID: () => String(++id)}});
  const div = document.createElement('div');
  const root = createRoot(div);
  const result = {risk:{score:0.7123,level:'high'}, ml_detection:{attack_type:'credential_theft',confidence:0.56,is_attack:true}};
  submitScenario.mockResolvedValueOnce(result).mockRejectedValueOnce(new Error()).mockResolvedValue(result);
  try {
    await act(async () => root.render(<ScenarioBatch />));
    await act(async () => div.querySelector('button').click());
    expect(div.textContent).toContain('RETRY REMAINING (7)');
    await act(async () => div.querySelectorAll('button')[1].click());
    expect(submitScenario.mock.calls.map(([flow]) => flow.sensor_event_id).join('')).toBe('122345678');
    expect(div.querySelectorAll('tbody tr')).toHaveLength(8);
    expect(div.textContent).toContain('71.2/100');
    expect(div.textContent).toContain('credential theft');
  } finally {
    act(() => root.unmount());
    if (oldCrypto) Object.defineProperty(window, 'crypto', oldCrypto);
    else delete window.crypto;
  }
});
