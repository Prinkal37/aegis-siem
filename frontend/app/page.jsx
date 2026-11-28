"use client";
import { useCallback, useEffect, useState } from "react";
import TokenBar from "@/components/TokenBar";
import IncidentTable from "@/components/IncidentTable";
import HeatMap from "@/components/HeatMap";
import IntegrityPanel from "@/components/IntegrityPanel";
import RulesEditor from "@/components/RulesEditor";
import { api, loadToken, saveToken } from "@/lib/api";
import { useAlertFeed } from "@/lib/useAlertFeed";

export default function Dashboard() {
  const [token, setToken] = useState("");
  const [savedToken, setSavedToken] = useState("");
  const [connected, setConnected] = useState(false);
  const [error, setError] = useState("");
  const [incidents, setIncidents] = useState(new Map());     // incident_id -> incident
  const [highlightId, setHighlightId] = useState(null);
  const [rules, setRules] = useState([]);
  const [chain, setChain] = useState(null);

  useEffect(() => { setSavedToken(loadToken()); }, []);      // read storage only in the browser

  const verify = useCallback(async () => {
    try { setChain(await (await api(token, "/api/v1/verify")).json()); }
    catch (e) { setError(e.message); }
  }, [token]);

  async function connect(newToken) {
    setError("");
    setToken(newToken);
    saveToken(newToken);
    try {
      const [alerts, ruleList, chainState] = await Promise.all([
        api(newToken, "/api/v1/alerts?limit=200").then((r) => r.json()),
        api(newToken, "/api/v1/rules").then((r) => r.json()),
        api(newToken, "/api/v1/verify").then((r) => r.json()),
      ]);
      setIncidents(new Map(alerts.map((a) => [a.incident_id, a])));
      setRules(ruleList);
      setChain(chainState);
      setConnected(true);
    } catch (e) {
      setConnected(false);
      setError(e.message.endsWith("401") ? "Wrong token" : e.message);
    }
  }

  // Live messages from the worker (new incident) and from /remediation (response result).
  const onMessage = useCallback((m) => {
    setIncidents((prev) => {
      const next = new Map(prev);
      if (m.type === "incident") {
        next.set(m.incident_id, { ...m, status: "open" });
      } else if (m.type === "remediation" && next.has(m.incident_id)) {
        const i = { ...next.get(m.incident_id), remediation: m.result, block_ms: m.block_ms };
        if (m.result === "blocked") i.status = "remediated";
        next.set(m.incident_id, i);
      }
      return next;
    });
    if (m.type === "incident") setHighlightId(m.incident_id);
  }, []);

  const feedStatus = useAlertFeed(token, connected, onMessage);
  const status = error ? `error: ${error}` : connected ? feedStatus : "not connected";

  return (
    <>
      <TokenBar key={savedToken} initialToken={savedToken} status={status} onConnect={connect} />
      <main className="grid">
        {connected ? (
          <>
            <IncidentTable incidents={incidents} highlightId={highlightId} />
            <HeatMap incidents={incidents} />
            <section className="panel">
              <IntegrityPanel token={token} chain={chain} onVerify={verify} />
              <RulesEditor token={token} rules={rules} />
            </section>
          </>
        ) : (
          <section className="panel wide muted">Enter the API token and connect.</section>
        )}
      </main>
    </>
  );
}
