// Risk heat map: incidents per compliance control per hour, over the last 12 hours.
function level(n) {
  if (n === 0) return 0;
  if (n === 1) return 1;
  if (n <= 3) return 2;
  if (n <= 6) return 3;
  return 4;
}

export default function HeatMap({ incidents }) {
  const now = new Date();
  now.setMinutes(0, 0, 0);
  const hours = Array.from({ length: 12 }, (_, k) => new Date(now.getTime() - (11 - k) * 3600e3));

  const counts = {};
  for (const i of incidents.values()) {
    const t = new Date(i.created_at);
    t.setMinutes(0, 0, 0);
    for (const c of i.controls?.length ? i.controls : ["(unmapped)"]) {
      counts[c] ??= {};
      counts[c][t.getTime()] = (counts[c][t.getTime()] || 0) + 1;
    }
  }
  const controls = Object.keys(counts).sort();

  return (
    <section className="panel">
      <h2>Risk heat map · incidents per control per hour</h2>
      <div className="scroll">
        {controls.length === 0 ? <p className="muted">No data.</p> : (
          <table className="heat">
            <thead>
              <tr><th>Control</th>{hours.map((h) => <th key={h.getTime()} className="c">{h.getHours()}h</th>)}</tr>
            </thead>
            <tbody>
              {controls.map((c) => (
                <tr key={c}>
                  <td>{c}</td>
                  {hours.map((h) => {
                    const n = counts[c][h.getTime()] || 0;
                    return (
                      <td key={h.getTime()} className="c" title={`${n} incident(s)`}
                          style={{ background: `var(--heat${level(n)})` }}>{n || ""}</td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
