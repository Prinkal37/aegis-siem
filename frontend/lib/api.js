// Every data call goes to the FastAPI backend on the same origin, with the bearer token.
export async function api(token, path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  if (!res.ok) throw new Error(`${path} -> ${res.status}`);
  return res;
}

// sessionStorage can be blocked (private windows, strict settings): never let that break the page.
export function saveToken(token) {
  try { sessionStorage.setItem("aegis_token", token); } catch {}
}
export function loadToken() {
  try { return sessionStorage.getItem("aegis_token") || ""; } catch { return ""; }
}
