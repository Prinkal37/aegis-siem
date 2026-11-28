"use client";
import { useState } from "react";
import { api } from "@/lib/api";
import Pill from "./Pill";

// Hash chain status (REQ-5.3) and the verified evidence export (REQ-6.2).
export default function IntegrityPanel({ token, chain, onVerify }) {
  const [note, setNote] = useState("");

  async function sealNow() {
    await api(token, "/api/v1/seal", { method: "POST" });
    setNote("Sealing… re-checking in 2 s");
    setTimeout(() => { setNote(""); onVerify(); }, 2000);
  }

  async function exportCsv() {
    try {
      const res = await api(token, "/api/v1/export.csv");
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = "aegis-evidence.csv";
      a.click();
      URL.revokeObjectURL(url);
      setNote("");
    } catch (e) {
      setNote(`Export refused: ${e.message} (is the chain broken?)`);
    }
  }

  return (
    <div>
      <h2>Evidence integrity</h2>
      <p>
        {!chain && <span className="muted">Not checked yet.</span>}
        {chain?.ok && (<><Pill kind="ok">intact</Pill> {chain.blocks_checked} block(s) verified. <span className="muted">{chain.reason}</span></>)}
        {chain && !chain.ok && (<><Pill kind="broken">BROKEN</Pill> first broken block: <strong>{chain.first_broken_block}</strong> — {chain.reason}</>)}
      </p>
      {note && <p className="muted">{note}</p>}
      <div className="row">
        <button className="ghost" onClick={sealNow}>Seal now</button>
        <button className="ghost" onClick={onVerify}>Verify chain</button>
        <button onClick={exportCsv}>Export evidence (CSV)</button>
      </div>
    </div>
  );
}
