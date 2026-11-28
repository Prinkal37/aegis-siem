"use client";
import { useEffect, useRef, useState } from "react";

// Opens the live WebSocket (REQ-6.1) and hands each message to onMessage.
// Browsers can't send an Authorization header on a WebSocket, so the token goes in the URL (see KNOWN_GAPS).
export function useAlertFeed(token, enabled, onMessage) {
  const [status, setStatus] = useState("not connected");
  const handler = useRef(onMessage);
  handler.current = onMessage;                      // always call the latest handler, without reconnecting

  useEffect(() => {
    if (!enabled || !token) return;
    let ws;
    let retry;
    let closed = false;

    function connect() {
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${window.location.host}/ws/alerts?token=${encodeURIComponent(token)}`);
      ws.onopen = () => setStatus("live");
      ws.onmessage = (e) => handler.current(JSON.parse(e.data));
      ws.onclose = () => {
        if (closed) return;
        setStatus("disconnected · retrying");
        retry = setTimeout(connect, 3000);          // reconnect if the API restarts
      };
    }
    connect();
    return () => { closed = true; clearTimeout(retry); ws && ws.close(); };
  }, [token, enabled]);

  return status;
}
