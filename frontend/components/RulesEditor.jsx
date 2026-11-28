"use client";
import { useState } from "react";
import { api } from "@/lib/api";

// Threshold editor (DFD 7.0 -> D6). Workers pick up a change within 30 s (rule cache).
function RuleRow({ token, rule }) {
  const [maxCount, setMaxCount] = useState(rule.max_count);
  const [windowSecs, setWindowSecs] = useState(rule.window_secs);
  const [state, setState] = useState("Save");

  async function save() {
    try {
      await api(token, `/api/v1/rules/${rule.rule_id}`, {
        method: "PUT",
        body: JSON.stringify({ max_count: Number(maxCount), window_secs: Number(windowSecs) }),
      });
      setState("Saved · applies within 30 s");
    } catch {
      setState("Rejected");
    }
  }

  return (
    <div className="row rule">
      <strong>{rule.name}</strong> <span className="muted">{rule.threat_id}</span>
      <label>max <input className="num" type="number" min={1} value={maxCount}
                        onChange={(e) => { setMaxCount(e.target.value); setState("Save"); }} /></label>
      <label>window s <input className="num" type="number" min={1} value={windowSecs}
                             onChange={(e) => { setWindowSecs(e.target.value); setState("Save"); }} /></label>
      <button className="ghost" onClick={save}>{state}</button>
    </div>
  );
}

export default function RulesEditor({ token, rules }) {
  return (
    <div>
      <h2 className="spaced">Detection thresholds</h2>
      {rules.length === 0 ? <p className="muted">—</p>
        : rules.map((r) => <RuleRow key={r.rule_id} token={token} rule={r} />)}
    </div>
  );
}
