import React from 'react';
import ReactDOM from 'react-dom/client';
import { act } from 'react-dom/test-utils';
import { io } from 'socket.io-client';
import { useSocket } from './useSocket';

jest.mock('socket.io-client', () => ({ io: jest.fn() }));

function Probe() {
  const socket = useSocket();
  return (
    <div>
      <span data-testid="state">{socket.connectionState}</span>
      <span data-testid="events">{socket.networkEvents.length}</span>
      <span data-testid="logs">{socket.logs.length}</span>
      <span data-testid="alerts">{socket.alerts.length}</span>
      <span data-testid="decisions">{socket.rlDecisions.length}</span>
      <span data-testid="ids">{socket.networkEvents.map((event) => event.event_id).join(',')}</span>
    </div>
  );
}

function makeSocket() {
  const handlers = {};
  const managerHandlers = {};
  return {
    connected: false,
    handlers,
    managerHandlers,
    on: jest.fn((event, handler) => { handlers[event] = handler; }),
    managerOn: jest.fn((event, handler) => { managerHandlers[event] = handler; }),
    io: {
      on: jest.fn((event, handler) => { managerHandlers[event] = handler; }),
    },
    emit: jest.fn(),
    disconnect: jest.fn(),
  };
}

const EVENT = {
  event_id: 'evt-dup-1',
  timestamp: '2026-10-22T12:00:00Z',
  src_ip: '203.0.113.9',
  dst_ip: '10.0.0.5',
  attack_type: 'port_scan',
  severity: 'high',
};

test('deduplicates fan-out events and reports live/reconnecting states', async () => {
  const socket = makeSocket();
  io.mockReturnValue(socket);

  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = ReactDOM.createRoot(container);
  await act(async () => {
    root.render(<Probe />);
  });

  expect(container.querySelector('[data-testid="state"]').textContent).toBe('connecting');

  await act(async () => {
    socket.handlers.connect();
  });
  expect(container.querySelector('[data-testid="state"]').textContent).toBe('live');

  await act(async () => {
    socket.handlers.attack({
      event: EVENT,
      log: { log_id: 'log-1' },
      alert: { alert_id: 'alert-1' },
      decision: { decision_id: 'decision-1' },
    });
    socket.handlers.network_event(EVENT);
    socket.handlers.log_entry({ log_id: 'log-1' });
    socket.handlers.attack_alert({ alert_id: 'alert-1' });
    socket.handlers.rl_decision({ decision_id: 'decision-1' });
  });

  expect(container.querySelector('[data-testid="events"]').textContent).toBe('1');
  expect(container.querySelector('[data-testid="logs"]').textContent).toBe('1');
  expect(container.querySelector('[data-testid="alerts"]').textContent).toBe('1');
  expect(container.querySelector('[data-testid="decisions"]').textContent).toBe('1');
  expect(container.querySelector('[data-testid="ids"]').textContent).toBe('evt-dup-1');

  await act(async () => {
    socket.handlers.disconnect();
  });
  expect(container.querySelector('[data-testid="state"]').textContent).toBe('reconnecting');

  await act(async () => {
    socket.handlers.connect();
  });
  expect(container.querySelector('[data-testid="state"]').textContent).toBe('live');

  root.unmount();
  document.body.innerHTML = '';
});
