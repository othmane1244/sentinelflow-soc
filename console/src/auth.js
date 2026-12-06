// Session de la console (P1.4). Le jeton vit dans sessionStorage : il disparaît à la
// fermeture de l'onglet, et la CSP de nginx limite ce qu'un script injecté pourrait en faire.
const KEY = "cyberstream.session";

export class AuthError extends Error {}

export function loadSession() {
  try {
    const s = JSON.parse(sessionStorage.getItem(KEY));
    if (s && s.token && s.expires_at * 1000 > Date.now()) return s;
  } catch {
    // session illisible : on repart de zéro
  }
  sessionStorage.removeItem(KEY);
  return null;
}

export function saveSession(session) {
  sessionStorage.setItem(KEY, JSON.stringify(session));
}

export function clearSession() {
  sessionStorage.removeItem(KEY);
}

export async function login(username, password) {
  const res = await fetch("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (res.status === 401) throw new AuthError("Identifiants invalides.");
  if (res.status === 429) throw new AuthError("Trop d'échecs : réessayer dans quelques minutes.");
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const session = await res.json();
  saveSession(session);
  return session;
}

export async function api(session, path, { method = "GET", body } = {}) {
  const res = await fetch(path, {
    method,
    headers: {
      Authorization: `Bearer ${session.token}`,
      ...(body ? { "Content-Type": "application/json" } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401) throw new AuthError("Session expirée.");
  if (res.status === 403) throw new Error("Action réservée au rôle analyste.");
  if (!res.ok) {
    let detail = "";
    try {
      detail = (await res.json()).detail;
    } catch {
      // corps non JSON
    }
    throw new Error(typeof detail === "string" && detail ? detail : `HTTP ${res.status}`);
  }
  return res.json();
}
