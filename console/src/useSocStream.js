import { useEffect, useRef, useState } from "react";

import { api, AuthError } from "./auth.js";

// Connexion WebSocket à l'API, avec reconnexion automatique. Le jeton passe en
// sous-protocole (« soc.bearer », jeton) : jamais dans l'URL.
export function useSocStream(session, onExpired) {
  const [incidents, setIncidents] = useState({});
  const [campaigns, setCampaigns] = useState({});
  const [stats, setStats] = useState(null);
  const [connected, setConnected] = useState(false);
  const [fresh, setFresh] = useState({}); // id -> horodatage de la dernière mise à jour en direct
  const [actionTick, setActionTick] = useState({}); // incident -> n° de version de ses actions
  const retry = useRef(1000);

  useEffect(() => {
    if (!session) return undefined;
    let ws;
    let timer;
    let closed = false;

    const connect = () => {
      const proto = window.location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${window.location.host}/ws`, ["soc.bearer", session.token]);
      let opened = false;
      ws.onopen = () => {
        opened = true;
        setConnected(true);
        retry.current = 1000;
      };
      ws.onmessage = (event) => {
        const msg = JSON.parse(event.data);
        if (msg.type === "snapshot") {
          const map = {};
          for (const inc of msg.data.incidents) map[inc.id] = inc;
          setIncidents(map);
          const camps = {};
          for (const c of msg.data.campaigns || []) camps[c.id] = c;
          setCampaigns(camps);
          setStats(msg.data.stats);
        } else if (msg.type === "incident") {
          setIncidents((prev) => ({ ...prev, [msg.data.id]: msg.data }));
          setFresh((prev) => ({ ...prev, [msg.data.id]: Date.now() }));
        } else if (msg.type === "campaign") {
          setCampaigns((prev) => ({ ...prev, [msg.data.id]: msg.data }));
        } else if (msg.type === "action") {
          const id = msg.data.incident_id;
          setActionTick((prev) => ({ ...prev, [id]: (prev[id] || 0) + 1 }));
        } else if (msg.type === "stats") {
          setStats(msg.data);
        }
      };
      ws.onclose = (event) => {
        setConnected(false);
        if (event.code === 4401 || event.code === 1008) {
          closed = true;
          onExpired();
          return;
        }
        if (!opened) {
          // poignée de main refusée (le navigateur ne donne pas la raison) : jeton expiré ?
          api(session, "/api/auth/me").catch((e) => {
            if (e instanceof AuthError) {
              closed = true;
              onExpired();
            }
          });
        }
        if (!closed) {
          timer = setTimeout(connect, retry.current);
          retry.current = Math.min(retry.current * 2, 15000);
        }
      };
    };

    connect();
    return () => {
      closed = true;
      clearTimeout(timer);
      ws && ws.close();
    };
  }, [session, onExpired]);

  return { incidents, campaigns, stats, connected, fresh, actionTick };
}

export function decideAction(session, incidentId, actionId, decision, note = "", ttl_s = 3600) {
  return api(session, `/api/incidents/${incidentId}/actions/${actionId}`, {
    method: "POST",
    body: { decision, note, ttl_s },
  });
}

export function updateStatus(session, id, status, note = "") {
  return api(session, `/api/incidents/${id}`, { method: "PATCH", body: { status, note } });
}
