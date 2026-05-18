import { useEffect, useRef, useCallback, useState } from "react";

const WS_URL = import.meta.env.VITE_WS_URL || "ws://localhost:4000";
const RECONNECT_DELAY = 3000;
const MAX_RECONNECT = 10;

export function useWebSocket(handlers = {}) {
  const ws = useRef(null);
  const reconnectCount = useRef(0);
  const [connected, setConnected] = useState(false);
  const [lastEvent, setLastEvent] = useState(null);
  const handlersRef = useRef(handlers);

  useEffect(() => { handlersRef.current = handlers; }, [handlers]);

  const connect = useCallback(() => {
    if (ws.current && ws.current.readyState === WebSocket.OPEN) return;

    try {
      const socket = new WebSocket(WS_URL);
      ws.current = socket;

      socket.onopen = () => {
        setConnected(true);
        reconnectCount.current = 0;
        socket.send(JSON.stringify({ type: "SUBSCRIBE", events: ["ALL"] }));
        handlersRef.current.onConnect?.();
      };

      socket.onmessage = (e) => {
        try {
          const data = JSON.parse(e.data);
          setLastEvent(data);

          const handler = handlersRef.current[data.type];
          if (handler) handler(data);
          handlersRef.current.onAny?.(data);
        } catch (err) {
          console.error("WS parse error:", err);
        }
      };

      socket.onclose = () => {
        setConnected(false);
        handlersRef.current.onDisconnect?.();
        if (reconnectCount.current < MAX_RECONNECT) {
          reconnectCount.current++;
          setTimeout(connect, RECONNECT_DELAY);
        }
      };

      socket.onerror = (err) => {
        console.error("WebSocket error:", err);
      };
    } catch (err) {
      console.error("WS connect error:", err);
      setTimeout(connect, RECONNECT_DELAY);
    }
  }, []);

  useEffect(() => {
    connect();
    return () => {
      if (ws.current) ws.current.close();
    };
  }, [connect]);

  const send = useCallback((data) => {
    if (ws.current?.readyState === WebSocket.OPEN) {
      ws.current.send(JSON.stringify(data));
    }
  }, []);

  return { connected, send, lastEvent };
}
