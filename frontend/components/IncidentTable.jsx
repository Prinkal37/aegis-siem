import Pill from "./Pill";

export default function IncidentTable({ incidents, highlightId }) {
  const rows = [...incidents.values()].sort((a, b) => b.incident_id - a.incident_id);
  return (
    <section className="panel wide">
      <h2>Live incidents <span className="muted small">({rows.length})</span></h2>
      <div className="scroll tall">
        <table>
          <thead>
            <tr>
              <th>#</th><th>Time (local)</th><th>Source IP</th><th>Threat</th>
              <th>Controls</th><th>Events</th><th>Status</th><th>Response</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 && (
              <tr><td colSpan={8} className="muted">No incidents yet.</td></tr>
            )}
            {rows.map((i) => (
              <tr key={i.incident_id} className={i.incident_id === highlightId ? "new" : ""}>
                <td>{i.incident_id}</td>
                <td>{new Date(i.created_at).toLocaleString()}</td>
                <td>{i.source_ip}</td>
                <td>{i.threat_id}</td>
                <td>{(i.controls || []).join(", ")}</td>
                <td>{i.event_count ?? i.count ?? ""}</td>
                <td><Pill kind={i.status}>{i.status}</Pill></td>
                <td>
                  {i.remediation
                    ? <Pill kind={i.remediation}>{i.remediation}</Pill>
                    : <span className="muted">pending</span>}
                  {i.block_ms != null && <span className="muted"> {i.block_ms} ms</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
