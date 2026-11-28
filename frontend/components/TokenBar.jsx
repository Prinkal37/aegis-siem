"use client";
import { useState } from "react";

export default function TokenBar({ initialToken, status, onConnect }) {
  const [value, setValue] = useState(initialToken);
  return (
    <header className="topbar">
      <h1>Aegis-SIEM · Command Center</h1>
      <form className="row" onSubmit={(e) => { e.preventDefault(); onConnect(value.trim()); }}>
        <input type="password" placeholder="API token" size={28} autoComplete="off"
               value={value} onChange={(e) => setValue(e.target.value)} />
        <button type="submit">Connect</button>
        <span className="muted small">{status}</span>
      </form>
    </header>
  );
}
