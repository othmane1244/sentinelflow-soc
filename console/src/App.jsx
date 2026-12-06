import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import {
  CLOSED, DETECTOR_LABEL, SEVERITIES, SEVERITY_LABEL, SEVERITY_RANK, STATUSES, STATUS_LABEL, TACTICS,
} from "./constants.js";
import { api, AuthError, clearSession, loadSession, login } from "./auth.js";
import { decideAction, updateStatus, useSocStream } from "./useSocStream.js";

const ACTION_LABEL = {
  proposed: "Proposée", approved: "Approuvée, en cours", rejected: "Rejetée", revoking: "Levée en cours",
  executed: "Active", failed: "Échec", expired: "Expirée", revoked: "Levée", unavailable: "Impossible",
};
const LEVEL_CLASS = { faible: "low", "modéré": "medium", "élevé": "high", critique: "critical" };

const fmtTime = (ms) =>
  ms ? new Date(ms).toLocaleTimeString("fr-FR", { hour12: false }) : "—";
const fmtNum = (n) => (n == null ? "—" : new Intl.NumberFormat("fr-FR").format(n));

function sortIncidents(list) {
  return [...list].sort(
    (a, b) =>
      CLOSED.has(a.status) - CLOSED.has(b.status) ||
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.last_seen_ms - a.last_seen_ms
  );
}

// ---------------------------------------------------------------- en-tête et compteurs
function Header({ connected, session, onLogout }) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);
  return (
    <header className="header">
      <div className="brand">
        <span className="brand-mark">◆</span> CyberStream AI
        <span className="brand-sub">Console SOC</span>
      </div>
      <div className="header-right">
        <span className={`conn ${connected ? "ok" : "ko"}`}>
          <span className="dot" /> {connected ? "Flux en direct" : "Reconnexion…"}
        </span>
        <span className="clock mono">{fmtTime(now)}</span>
        <span className="user">
          {session.user} <span className={`role role-${session.role}`}>{session.role === "analyst" ? "analyste" : "lecteur"}</span>
        </span>
        <button className="btn" onClick={onLogout}>Se déconnecter</button>
      </div>
    </header>
  );
}

function Counters({ stats, openCount }) {
  const alerts = stats?.alerts_last_hour || {};
  const latency = stats?.latency_ms || {};
  const latencyBad = latency.avg != null && latency.avg > 5000;
  return (
    <section className="counters">
      <div className="tile">
        <div className="tile-label">Événements / s</div>
        <div className="tile-value mono">{fmtNum(stats?.events_per_s)}</div>
      </div>
      {SEVERITIES.map((s) => (
        <div key={s} className={`tile sev-${s} ${alerts[s] ? "lit" : ""}`}>
          <div className="tile-label">{SEVERITY_LABEL[s]} · 1 h</div>
          <div className="tile-value mono">{fmtNum(alerts[s] || 0)}</div>
        </div>
      ))}
      <div className={`tile ${latencyBad ? "warn" : ""}`}>
        <div className="tile-label">Latence moy. / p95</div>
        <div className="tile-value mono">
          {latency.avg == null ? "—" : `${(latency.avg / 1000).toFixed(1)} s`}
          <span className="tile-sub"> / {latency.p95 == null ? "—" : `${(latency.p95 / 1000).toFixed(1)} s`}</span>
        </div>
      </div>
      <div className="tile">
        <div className="tile-label">Incidents ouverts</div>
        <div className="tile-value mono">{fmtNum(openCount)}</div>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- fil des alertes
function SeverityBadge({ severity }) {
  return <span className={`badge sev-${severity}`}>{SEVERITY_LABEL[severity] || severity}</span>;
}

function AlertFeed({ incidents, total, selectedId, onSelect, fresh, showClosed, setShowClosed }) {
  const now = Date.now();
  return (
    <section className="panel feed">
      <div className="panel-head">
        <h2>
          Alertes en direct
          {total > incidents.length && (
            <span
              className="feed-count"
              title="La console reçoit les 200 incidents prioritaires (critiques et récents en tête). Le total vient de l'API."
            >
              {" "}· {fmtNum(incidents.length)} affichés sur {fmtNum(total)}
            </span>
          )}
        </h2>
        <label className="toggle">
          <input type="checkbox" checked={showClosed} onChange={(e) => setShowClosed(e.target.checked)} />
          Afficher les incidents clos
        </label>
      </div>
      <div className="feed-scroll">
        <table>
          <thead>
            <tr>
              <th>Gravité</th>
              <th>Dernière</th>
              <th>Type</th>
              <th>IP source</th>
              <th>Détecteurs</th>
              <th className="num">Nb</th>
              <th>Statut</th>
            </tr>
          </thead>
          <tbody>
            {incidents.length === 0 && (
              <tr>
                <td colSpan={7} className="empty">
                  Aucune alerte. Lancer une attaque : <code>docker compose exec attacker bash /scripts/scenario_full.sh</code>
                </td>
              </tr>
            )}
            {incidents.map((inc) => (
              <tr
                key={inc.id}
                className={[
                  `row sev-${inc.severity}`,
                  inc.id === selectedId ? "selected" : "",
                  fresh[inc.id] && now - fresh[inc.id] < 3000 ? "flash" : "",
                  CLOSED.has(inc.status) ? "closed" : "",
                ].join(" ")}
                onClick={() => onSelect(inc.id)}
              >
                <td>
                  <SeverityBadge severity={inc.severity} />
                  {inc.fused && <span className="fused" title="Signalée par plusieurs détecteurs : gravité relevée">▲</span>}
                </td>
                <td className="mono">{fmtTime(inc.last_seen_ms)}</td>
                <td>{inc.type}</td>
                <td className="mono">{inc.src_ip}</td>
                <td className="muted">{inc.detectors.map((d) => DETECTOR_LABEL[d] || d).join(", ")}</td>
                <td className="num mono">{inc.count}</td>
                <td><span className={`status st-${inc.status}`}>{STATUS_LABEL[inc.status]}</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- détail
function useExplain(session, incident, tick, onExpired) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const key = incident ? `${incident.id}|${incident.count}|${incident.status}|${tick || 0}` : "";
  const reload = useCallback(() => {
    if (!incident) return undefined;
    let alive = true;
    api(session, `/api/incidents/${incident.id}/explain`)
      .then((d) => { if (alive) { setData(d); setError(null); } })
      .catch((e) => {
        if (e instanceof AuthError) onExpired();
        else if (alive) setError(e.message);
      });
    return () => { alive = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, session]);
  useEffect(reload, [reload]);
  return { data: data && incident && data.incident === incident.id ? data : null, error, reload };
}

function Explanation({ data }) {
  if (!data) return <p className="muted">Chargement de l'explication…</p>;
  const latest = data.latest;
  return (
    <div className="explain">
      <p>{data.summary}</p>
      {latest && (
        <>
          <h4>Pourquoi (dernière alerte)</h4>
          <p>{latest.why}</p>
          {latest.evidence.length > 0 && (
            <>
              <h4>Preuves</h4>
              <ul className="evidence mono">{latest.evidence.map((e) => <li key={e}>{e}</li>)}</ul>
            </>
          )}
        </>
      )}
      <h4>Actions recommandées</h4>
      <ol className="recommended">{data.recommended.map((r) => <li key={r}>{r}</li>)}</ol>
    </div>
  );
}

function ResponseActions({ session, incident, data, onDone }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  if (!data || data.actions.length === 0) return null;
  const canAct = session.role === "analyst" && data.response_enabled;
  const decide = async (a, decision) => {
    const verb = { approve: "Bloquer", reject: "Rejeter le blocage de", revoke: "Lever le blocage de" }[decision];
    if (!window.confirm(`${verb} ${a.target} sur ${a.asset}${decision === "approve" ? " pendant 1 h" : ""} ?`)) return;
    setBusy(true);
    setError(null);
    try {
      await decideAction(session, incident.id, a.action_id, decision);
      onDone();
    } catch (e) {
      setError(`Échec : ${e.message}`);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <h3>Réponse (validation de l'analyste)</h3>
      {!data.response_enabled && <p className="muted">Réponse désactivée : SOC_RESPONSE_SECRET absent.</p>}
      <ul className="actions">
        {data.actions.map((a) => (
          <li key={a.action_id}>
            <span>Bloquer <span className="mono">{a.target}</span> sur <span className="mono">{a.asset}</span></span>
            <span className={`astatus as-${a.status}`}>{ACTION_LABEL[a.status] || a.status}</span>
            {a.expires_at && a.status === "executed" && <span className="muted"> jusqu'à {fmtTime(a.expires_at)}</span>}
            {(a.refused_reason || a.detail) && <div className="muted small">{a.refused_reason || a.detail}</div>}
            {canAct && !a.refused_reason && (
              <span className="action-buttons">
                {["proposed", "rejected", "failed", "expired", "revoked"].includes(a.status) && (
                  <button className="btn danger" disabled={busy} onClick={() => decide(a, "approve")}>Approuver</button>
                )}
                {a.status === "proposed" && (
                  <button className="btn" disabled={busy} onClick={() => decide(a, "reject")}>Rejeter</button>
                )}
                {a.status === "executed" && (
                  <button className="btn" disabled={busy} onClick={() => decide(a, "revoke")}>Lever</button>
                )}
              </span>
            )}
          </li>
        ))}
      </ul>
      {error && <p className="error">{error}</p>}
    </>
  );
}

function AlertDetail({ incident, session, campaigns, actionTick, onExpired }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const explain = useExplain(session, incident, incident && actionTick[incident.id], onExpired);
  const canEdit = session.role === "analyst";
  if (!incident) {
    return (
      <section className="panel detail">
        <div className="panel-head"><h2>Détail</h2></div>
        <p className="muted pad">Sélectionner une alerte dans le fil.</p>
      </section>
    );
  }
  const change = async (status) => {
    setBusy(true);
    setError(null);
    try {
      await updateStatus(session, incident.id, status);
    } catch (e) {
      if (e instanceof AuthError) onExpired();
      setError(`Échec : ${e.message}`);
    } finally {
      setBusy(false);
    }
  };
  const latest = incident.alerts[0] || {};
  const ti = incident.threat_intel;
  return (
    <section className={`panel detail sev-${incident.severity}`}>
      <div className="panel-head">
        <h2>{incident.type}</h2>
        <SeverityBadge severity={incident.severity} />
      </div>
      <div className="detail-body">
        <dl className="facts">
          <dt>IP source</dt><dd className="mono">{incident.src_ip}</dd>
          <dt>Cibles</dt><dd className="mono">{incident.dst_ips.join(", ") || "—"}</dd>
          <dt>Période</dt><dd className="mono">{fmtTime(incident.first_seen_ms)} → {fmtTime(incident.last_seen_ms)}</dd>
          <dt>Détecteurs</dt>
          <dd>
            {incident.detectors.map((d) => DETECTOR_LABEL[d] || d).join(" + ")}
            {incident.fused && <span className="fused-note"> · gravité relevée ({SEVERITY_LABEL[incident.base_severity]} → {SEVERITY_LABEL[incident.severity]})</span>}
          </dd>
          <dt>Score max</dt><dd className="mono">{incident.max_score}</dd>
          <dt>Alertes</dt>
          <dd>{Object.entries(incident.types).map(([t, n]) => `${t} ×${n}`).join(", ")}</dd>
          {incident.kill_chain?.length > 0 && (
            <>
              <dt>Kill chain</dt>
              <dd className={incident.progression ? "progress" : ""}>
                {incident.kill_chain.join(" → ")}{incident.progression && " · progression"}
              </dd>
            </>
          )}
          {incident.campaigns?.length > 0 && (
            <>
              <dt>Campagnes</dt>
              <dd>
                {incident.campaigns.map((id) => {
                  const c = campaigns[id];
                  return <div key={id}>{c ? `${c.family} contre ${c.target} · ${c.sources} sources` : id}</div>;
                })}
              </dd>
            </>
          )}
          {ti && (
            <>
              <dt>Threat intel</dt>
              <dd className="ti">
                {ti.ip && <div>IP {ti.ip.indicator} · {ti.ip.category} ({ti.ip.source}, confiance {ti.ip.confidence})</div>}
                {(ti.domains || []).map((d) => (
                  <div key={d.matched}>Domaine {d.matched} · {d.category} ({d.source}, confiance {d.confidence})</div>
                ))}
              </dd>
            </>
          )}
          <dt>MITRE ATT&CK</dt>
          <dd>
            {incident.mitre.length === 0 && "—"}
            {incident.mitre.map((m) => (
              <a key={m.technique} href={m.url} target="_blank" rel="noreferrer" className="mitre-link">
                {m.technique} {m.name}
              </a>
            ))}
          </dd>
        </dl>

        <div className="status-bar">
          {STATUSES.map((s) => (
            <button
              key={s}
              disabled={busy || !canEdit}
              title={canEdit ? undefined : "Réservé au rôle analyste"}
              className={`btn st-${s} ${incident.status === s ? "active" : ""}`}
              onClick={() => change(s)}
            >
              {STATUS_LABEL[s]}
            </button>
          ))}
        </div>
        {error && <p className="error">{error}</p>}

        <h3>Explication</h3>
        {explain.error ? <p className="error">{explain.error}</p> : <Explanation data={explain.data} />}
        <ResponseActions session={session} incident={incident} data={explain.data} onDone={explain.reload} />

        <h3>Détails bruts (dernière alerte)</h3>
        <ul className="evidence mono">
          {(latest.evidence || []).map((e) => <li key={e}>{e}</li>)}
          {Object.entries(latest.details || {}).filter(([, v]) => v !== "").map(([k, v]) => (
            <li key={k}><span className="muted">{k}</span> {String(v).slice(0, 160)}</li>
          ))}
        </ul>

        {incident.history?.length > 0 && (
          <>
            <h3>Changements de statut</h3>
            <ul className="history">
              {incident.history.slice(-8).reverse().map((h) => (
                <li key={`${h.at_ms}-${h.status}`}>
                  <span className="mono">{fmtTime(h.at_ms)}</span> {STATUS_LABEL[h.from] || h.from} → {STATUS_LABEL[h.status]}
                  <span className="muted"> · {h.by}{h.note ? ` · ${h.note}` : ""}</span>
                </li>
              ))}
            </ul>
          </>
        )}

        <h3>Historique des alertes</h3>
        <ul className="history">
          {incident.alerts.slice(0, 12).map((a) => (
            <li key={a.alert_id}>
              <span className={`pip sev-${a.severity}`} />
              <span className="mono">{a.timestamp?.slice(11, 19)}</span> {a.type}
              <span className="muted"> · {a.detector}{a.details?.rule ? ` ${a.details.rule}` : ""}</span>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- graphiques
const axis = { stroke: "#5b6782", fontSize: 11 };

function Throughput({ series }) {
  const data = (series || []).map((p) => ({ ...p, label: fmtTime(p.t) }));
  return (
    <section className="panel chart">
      <div className="panel-head"><h2>Débit (2 dernières minutes)</h2></div>
      <ResponsiveContainer width="100%" height="85%">
        <AreaChart data={data} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}>
          <defs>
            <linearGradient id="gEvents" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#4ea8ff" stopOpacity={0.5} />
              <stop offset="100%" stopColor="#4ea8ff" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="#1c2537" vertical={false} />
          <XAxis dataKey="label" tick={axis} interval={29} />
          <YAxis yAxisId="e" tick={axis} width={44} />
          <YAxis yAxisId="a" orientation="right" tick={axis} width={30} allowDecimals={false} />
          <Tooltip contentStyle={{ background: "#121826", border: "1px solid #26324a" }} />
          <Area yAxisId="e" type="monotone" dataKey="events" name="Événements/s" stroke="#4ea8ff" fill="url(#gEvents)" isAnimationActive={false} />
          <Area yAxisId="a" type="step" dataKey="alerts" name="Alertes/s" stroke="#ff4d5e" fill="#ff4d5e33" isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </section>
  );
}

const TYPE_COLORS = ["#ff4d5e", "#ff9f43", "#f7d046", "#4ea8ff", "#a78bfa", "#34d399", "#f472b6", "#94a3b8"];

function Distribution({ distribution }) {
  const data = Object.entries(distribution || {}).map(([type, count]) => ({ type, count }));
  return (
    <section className="panel chart">
      <div className="panel-head"><h2>Répartition des attaques (1 h)</h2></div>
      {data.length === 0 ? (
        <p className="muted pad">Pas encore d'alerte.</p>
      ) : (
        <ResponsiveContainer width="100%" height="85%">
          <BarChart data={data} layout="vertical" margin={{ top: 4, right: 16, left: 8, bottom: 0 }}>
            <XAxis type="number" tick={axis} allowDecimals={false} />
            <YAxis type="category" dataKey="type" tick={axis} width={120} />
            <Tooltip cursor={{ fill: "#ffffff08" }} contentStyle={{ background: "#121826", border: "1px solid #26324a" }} />
            <Bar dataKey="count" name="Alertes" isAnimationActive={false}>
              {data.map((d, i) => <Cell key={d.type} fill={TYPE_COLORS[i % TYPE_COLORS.length]} />)}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </section>
  );
}

function MitreMatrix({ mitre }) {
  const counts = {};
  for (const [tech, info] of Object.entries(mitre || {})) {
    for (const t of tech.split(">")) counts[t] = (counts[t] || 0) + info.count;
  }
  const max = Math.max(1, ...Object.values(counts));
  return (
    <section className="panel chart">
      <div className="panel-head"><h2>Matrice MITRE ATT&CK (1 h)</h2></div>
      <div className="matrix">
        {TACTICS.map((tactic) => (
          <div key={tactic.name} className="tactic">
            <div className="tactic-name">{tactic.name}</div>
            {tactic.techniques.map(([id, name]) => {
              const n = counts[id] || 0;
              return (
                <a
                  key={id}
                  className={`technique ${n ? "seen" : ""}`}
                  style={n ? { background: `rgba(255, 77, 94, ${0.25 + 0.6 * (n / max)})` } : undefined}
                  href={`https://attack.mitre.org/techniques/${id}/`}
                  target="_blank"
                  rel="noreferrer"
                  title={`${id} ${name} : ${n} alerte(s)`}
                >
                  <span className="mono">{id}</span>
                  <span className="technique-name">{name}</span>
                  {n > 0 && <span className="technique-count mono">{n}</span>}
                </a>
              );
            })}
          </div>
        ))}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- posture : risque et campagnes
function AssetRisk({ session, tick, onExpired }) {
  const [rows, setRows] = useState([]);
  useEffect(() => {
    let alive = true;
    const load = () =>
      api(session, "/api/assets/risk")
        .then((r) => alive && setRows(r))
        .catch((e) => e instanceof AuthError && onExpired());
    load();
    const t = setInterval(load, 10000);
    return () => { alive = false; clearInterval(t); };
  }, [session, tick, onExpired]);
  return (
    <section className="panel chart">
      <div className="panel-head"><h2>Risque par actif</h2></div>
      <div className="feed-scroll">
        <table>
          <thead><tr><th>Actif</th><th className="num">Crit.</th><th className="num">Incidents</th><th>Risque</th></tr></thead>
          <tbody>
            {rows.length === 0 && <tr><td colSpan={4} className="empty">Aucun actif.</td></tr>}
            {rows.slice(0, 20).map((r) => (
              <tr key={r.ip} title={r.top.map((t) => `${t.src_ip} ${t.type} (+${t.contribution})`).join("\n")}>
                <td><div>{r.name}</div><div className="mono muted small">{r.ip}</div></td>
                <td className="num mono">{r.criticality}</td>
                <td className="num mono">{r.open_incidents}</td>
                <td>
                  <div className="riskbar"><span className={`sev-${LEVEL_CLASS[r.level]}`} style={{ width: `${r.score}%` }} /></div>
                  <span className="mono small">{r.score} · {r.level}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function Campaigns({ campaigns }) {
  const list = Object.values(campaigns).sort((a, b) => b.last_seen_ms - a.last_seen_ms).slice(0, 20);
  return (
    <section className="panel chart">
      <div className="panel-head"><h2>Campagnes multi-sources</h2></div>
      <div className="feed-scroll">
        <table>
          <thead><tr><th>Gravité</th><th>Famille</th><th>Cible</th><th className="num">Sources</th><th>Dernière</th></tr></thead>
          <tbody>
            {list.length === 0 && <tr><td colSpan={5} className="empty">Aucune campagne (≥ 3 sources en 10 min).</td></tr>}
            {list.map((c) => (
              <tr key={c.id} title={c.src_ips.join(", ")}>
                <td><SeverityBadge severity={c.severity} /></td>
                <td>{c.family}</td>
                <td className="mono">{c.kind === "account" ? `compte ${c.target}` : c.target}</td>
                <td className="num mono">{c.sources}</td>
                <td className="mono">{fmtTime(c.last_seen_ms)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- connexion
function Login({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onLogin(await login(username, password));
    } catch (err) {
      setError(err instanceof AuthError ? err.message : `Connexion impossible (${err.message}).`);
      setPassword("");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="login">
      <form className="panel login-box" onSubmit={submit}>
        <div className="brand"><span className="brand-mark">◆</span> CyberStream AI</div>
        <p className="muted">Console SOC : accès réservé.</p>
        <label>Identifiant<input autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required maxLength={64} /></label>
        <label>Mot de passe<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required maxLength={256} /></label>
        <button className="btn primary" disabled={busy}>{busy ? "Connexion…" : "Se connecter"}</button>
        {error && <p className="error">{error}</p>}
      </form>
    </div>
  );
}

// ---------------------------------------------------------------- page
export default function App() {
  const [session, setSession] = useState(loadSession);
  const onExpired = useCallback(() => {
    clearSession();
    setSession(null);
  }, []);
  if (!session) return <Login onLogin={setSession} />;
  return <Console session={session} onExpired={onExpired} />;
}

function Console({ session, onExpired }) {
  const { incidents, campaigns, stats, connected, fresh, actionTick } = useSocStream(session, onExpired);
  const [selectedId, setSelectedId] = useState(null);
  const [showClosed, setShowClosed] = useState(false);

  const all = useMemo(() => sortIncidents(Object.values(incidents)), [incidents]);
  const visible = useMemo(() => (showClosed ? all : all.filter((i) => !CLOSED.has(i.status))), [all, showClosed]);
  // La console ne reçoit que les 200 premiers incidents : les comptes viennent de l'API,
  // qui les envoie chaque seconde avec ses statistiques. La liste locale ne sert qu'en secours.
  const counts = stats?.incident_counts;
  const openCount = counts ? counts.open : all.length - all.filter((i) => CLOSED.has(i.status)).length;
  const feedTotal = counts ? (showClosed ? counts.total : counts.open) : visible.length;
  // Le détail reste sur l'incident choisi : sans cela il sauterait à chaque nouvelle alerte en tête du fil.
  useEffect(() => {
    if (!incidents[selectedId] && visible.length) setSelectedId(visible[0].id);
  }, [incidents, selectedId, visible]);
  const selected = incidents[selectedId];

  return (
    <div className="app">
      <Header connected={connected} session={session} onLogout={onExpired} />
      <Counters stats={stats} openCount={openCount} />
      <main className="main">
        <AlertFeed
          incidents={visible}
          total={feedTotal}
          selectedId={selected?.id}
          onSelect={setSelectedId}
          fresh={fresh}
          showClosed={showClosed}
          setShowClosed={setShowClosed}
        />
        <AlertDetail incident={selected} session={session} campaigns={campaigns} actionTick={actionTick} onExpired={onExpired} />
      </main>
      <section className="charts">
        <Throughput series={stats?.series} />
        <MitreMatrix mitre={stats?.mitre} />
      </section>
      <section className="posture">
        <Distribution distribution={stats?.attack_distribution} />
        <AssetRisk session={session} tick={openCount} onExpired={onExpired} />
        <Campaigns campaigns={campaigns} />
      </section>
    </div>
  );
}
