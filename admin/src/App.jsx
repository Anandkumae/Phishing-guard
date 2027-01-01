import { useEffect, useMemo, useState } from "react";
import AppLayout, { PageHeader as PageTitle } from "./components/AppLayout.jsx";
import { api } from "./services/api.js";
import URLScannerPage from "./pages/URLScannerPage.jsx";
import SettingsPage from "./pages/SettingsPage.jsx";

const PAGE_SIZE = 25;

function metricValue(metrics, key) {
  const value = metrics?.test_metrics?.[key];
  return Number.isFinite(value) ? `${(value * 100).toFixed(1)}%` : "Not reported";
}

function dateTime(value) {
  return value ? new Date(value).toLocaleString() : "—";
}

function App() {
  const [token, setToken] = useState(() => sessionStorage.getItem("adminToken") || "");
  const [username, setUsername] = useState(() => sessionStorage.getItem("adminUser") || "");
  const [page, setPage] = useState("overview");
  const [data, setData] = useState({});
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme || "dark");
  const [loading, setLoading] = useState(false);
  const [apiConnected, setApiConnected] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);
  const [pages, setPages] = useState({ history: 0, domains: 0, reports: 0 });
  const [historyFilters, setHistoryFilters] = useState({ domain: "", verdict: "", risk_level: "" });
  const [reportStatusFilter, setReportStatusFilter] = useState("");

  const endpoints = useMemo(() => ({
    overview: [
      ["overview", "/api/v1/admin/overview"],
      ["domains", "/api/v1/admin/flagged-domains?limit=6"],
      ["models", "/api/v1/admin/models"],
      ["recentScans", "/api/v1/history?limit=5&offset=0"]
    ],
    history: [["history", `/api/v1/history?${new URLSearchParams({
      limit: PAGE_SIZE,
      offset: pages.history * PAGE_SIZE,
      ...(historyFilters.domain ? { domain: historyFilters.domain } : {}),
      ...(historyFilters.verdict ? { verdict: historyFilters.verdict } : {}),
      ...(historyFilters.risk_level ? { risk_level: historyFilters.risk_level } : {})
    })}`]],
    domains: [["domains", `/api/v1/admin/flagged-domains?limit=${PAGE_SIZE}&offset=${pages.domains * PAGE_SIZE}`]],
    overrides: [["overrides", "/api/v1/overrides?include_expired=true"]],
    reports: [["reports", `/api/v1/admin/reports?${new URLSearchParams({
      limit: PAGE_SIZE,
      offset: pages.reports * PAGE_SIZE,
      ...(reportStatusFilter ? { status: reportStatusFilter } : {})
    })}`]],
    performance: [["models", "/api/v1/admin/models"]],
    versions: [["models", "/api/v1/admin/models"]],
    retraining: [["models", "/api/v1/admin/models"], ["jobs", "/api/v1/admin/retraining?limit=10"]]
  }), [pages, historyFilters, reportStatusFilter]);

  useEffect(() => {
    if (!token || !endpoints[page]) {
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    setError("");
    Promise.all(endpoints[page].map(async ([key, path]) => [key, await api(path, token)]))
      .then((entries) => {
        if (active) {
          setData((current) => ({ ...current, ...Object.fromEntries(entries) }));
          setApiConnected(true);
        }
      })
      .catch((requestError) => {
        if (!active) return;
        setApiConnected(false);
        if (requestError.status === 401 || requestError.status === 403) {
          sessionStorage.removeItem("adminToken");
          setToken("");
          setUsername("");
        }
        setError(requestError.message);
      })
      .finally(() => active && setLoading(false));
    return () => { active = false; };
  }, [token, page, refreshKey, endpoints]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    const themeColor = document.querySelector('meta[name="theme-color"]');
    if (themeColor) themeColor.setAttribute("content", theme === "light" ? "#f4f5f8" : "#0b0b0e");
    try {
      localStorage.setItem("phishguard-theme", theme);
    } catch (storageError) {
      setNotice(`Theme changed for this session, but the preference could not be saved: ${storageError.message}`);
    }
  }, [theme, setNotice]);

  async function login(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setLoading(true);
    setError("");
    setNotice("");
    try {
      const result = await api("/api/v1/admin/login", "", {
        method: "POST",
        body: JSON.stringify({
          username: form.get("username"),
          password: form.get("password")
        })
      });
      sessionStorage.setItem("adminToken", result.access_token);
      sessionStorage.setItem("adminUser", result.username);
      setToken(result.access_token);
      setUsername(result.username);
    } catch (loginError) {
      setError(loginError.message);
    } finally {
      setLoading(false);
    }
  }

  async function changePassword(currentPassword, newPassword) {
    await api("/api/v1/admin/password", token, {
      method: "PATCH",
      body: JSON.stringify({
        current_password: currentPassword,
        new_password: newPassword
      })
    });
    logout();
    setNotice("Password updated. Sign in with your new password.");
  }

  async function perform(action, message) {
    setError("");
    setNotice("");
    try {
      await action();
      setNotice(message);
      setRefreshKey((key) => key + 1);
    } catch (actionError) {
      setError(actionError.message);
    }
  }

  function logout() {
    sessionStorage.removeItem("adminToken");
    sessionStorage.removeItem("adminUser");
    setToken("");
    setUsername("");
    setData({});
    setPage("overview");
  }

  if (!token) {
    return (
      <div className="login-shell">
        <div className="login-decoration"><span>PG</span><div className="orbit orbit-one" /><div className="orbit orbit-two" /></div>
        <form className="login-card" onSubmit={login}>
          <div className="brand-lockup"><span className="brand-icon">PG</span><span>PHISHING GUARD <small>THREAT OPERATIONS</small></span></div>
          <p className="kicker">SECURE ADMIN CONSOLE</p>
          <h1>Welcome back</h1>
          <p className="muted">Sign in with an administrator account to review live detection data.</p>
          <label>Username or email<input name="username" autoComplete="username" required /></label>
          <label>Password<input name="password" type="password" autoComplete="current-password" required /></label>
          {error && <div className="alert error-alert" role="alert">{error}</div>}
          {notice && <div className="alert success-alert" role="status">{notice}</div>}
          <button className="button primary wide" disabled={loading}>{loading ? "Signing in…" : "Sign in securely"}</button>
          <p className="login-note">Credentials are verified by the Phishing Guard API. No demo account or sample data is used.</p>
        </form>
      </div>
    );
  }

  return (
    <AppLayout
      page={page}
      setPage={(nextPage) => { setPage(nextPage); setError(""); setNotice(""); }}
      username={username}
      apiConnected={apiConnected}
      reportCount={data.reports?.total || 0}
      onLogout={logout}
      theme={theme}
      onThemeToggle={() => setTheme((current) => current === "dark" ? "light" : "dark")}
      onRefresh={() => setRefreshKey((key) => key + 1)}
    >
      {error && <div className="alert error-alert" role="alert"><strong>Request failed</strong><span>{error}</span></div>}
      {notice && <div className="alert success-alert" role="status">{notice}</div>}
      {loading && <div className="loading-bar"><span /></div>}
      {!loading && !error && <PageContent
        page={page}
        data={data}
        perform={perform}
        token={token}
        pages={pages}
        setPages={setPages}
        refresh={() => setRefreshKey((key) => key + 1)}
        setNotice={setNotice}
        setError={setError}
        historyFilters={historyFilters}
        setHistoryFilters={setHistoryFilters}
        reportStatusFilter={reportStatusFilter}
        setReportStatusFilter={setReportStatusFilter}
        setApiConnected={setApiConnected}
        theme={theme}
        setTheme={setTheme}
        username={username}
        onChangePassword={changePassword}
        onLogout={logout}
      />}
    </AppLayout>
  );
}

function PageContent({ page, data, perform, token, pages, setPages, refresh, setNotice, setError, historyFilters, setHistoryFilters, reportStatusFilter, setReportStatusFilter, setApiConnected, theme, setTheme, username, onChangePassword, onLogout }) {
  if (page === "overview") return <Overview overview={data.overview} domains={data.domains?.items || []} recentScans={data.recentScans} model={data.models?.active_model} />;
  if (page === "scanner") return <URLScannerPage onApiStatus={setApiConnected} />;
  if (page === "history") return <History data={data.history} page={pages.history} filters={historyFilters} setFilters={setHistoryFilters} setPage={(value) => setPages((current) => ({ ...current, history: value }))} />;
  if (page === "domains") return <FlaggedDomains data={data.domains} page={pages.domains} setPage={(value) => setPages((current) => ({ ...current, domains: value }))} />;
  if (page === "overrides") return <Overrides items={data.overrides || []} perform={perform} token={token} />;
  if (page === "reports") return <Reports data={data.reports} page={pages.reports} setPage={(value) => setPages((current) => ({ ...current, reports: value }))} perform={perform} token={token} statusFilter={reportStatusFilter} setStatusFilter={setReportStatusFilter} />;
  if (page === "performance") return <Performance active={data.models?.active_model} />;
  if (page === "versions") return <Versions models={data.models} perform={perform} token={token} />;
  if (page === "retraining") return <Retraining jobs={data.jobs} perform={perform} token={token} refresh={refresh} setNotice={setNotice} setError={setError} />;
  if (page === "settings") return <SettingsPage theme={theme} setTheme={setTheme} username={username} onChangePassword={onChangePassword} onLogout={onLogout} />;
  return null;
}

function Overview({ overview, domains, recentScans, model }) {
  const distributionTotal = (overview?.phishing_detections || 0) + (overview?.suspicious_scans || 0) + (overview?.legitimate_scans || 0);
  return <>
    <PageTitle eyebrow="THREAT LANDSCAPE" title="Security overview" description="Monitor phishing activity, URL scanning, and model status using live service records." />
    <div className="stat-grid">
      <Stat label="Total scans" value={overview?.total_scans} icon="⌕" />
      <Stat label="Phishing detections" value={overview?.phishing_detections} icon="⚑" tone="red" />
      <Stat label="Suspicious" value={overview?.suspicious_scans} icon="◈" tone="amber" />
      <Stat label="Legitimate" value={overview?.legitimate_scans} icon="✓" tone="green" />
    </div>
    <div className="content-grid dashboard-charts">
      <section className="panel trend-panel">
        <div className="panel-heading"><div><h2>Threat activity over time</h2><p>Daily verdict counts · last 14 days</p></div><span className="live-tag">LIVE DATA</span></div>
        {!overview?.trend?.length || overview.total_scans === 0
          ? <Empty>No scan records are available yet.</Empty>
          : <TrendChart trend={overview.trend} />}
        <div className="legend"><span><i className="red-dot" />Phishing</span><span><i className="amber-dot" />Suspicious</span><span><i className="green-dot" />Legitimate</span></div>
      </section>
      <section className="panel distribution-panel">
        <div className="panel-heading"><div><h2>Threat distribution</h2><p>Recorded verdicts · all-time totals</p></div></div>
        <DistributionChart overview={overview} total={distributionTotal} />
      </section>
    </div>
    <div className="content-grid dashboard-lower">
      <section className="panel table-panel"><div className="panel-heading"><div><h2>Recent scans</h2><p>Latest privacy-redacted scan records</p></div></div><RecentScansTable items={recentScans?.items || []} /></section>
      <section className="panel model-panel">
        <div className="panel-heading"><div><h2>Active model</h2><p>Loaded inference artifact</p></div><span className={`state-pill ${model?.loaded ? "good" : "bad"}`}>{model?.loaded ? "READY" : "NOT LOADED"}</span></div>
        {model ? <>
          <div className="model-name">{model.name || "Unnamed model"}</div><p className="version-line">Version <strong>{model.version || "Unknown"}</strong></p>
          <div className="mini-metrics"><span>Precision<strong>{metricValue(model.metrics, "precision")}</strong></span><span>Recall<strong>{metricValue(model.metrics, "recall")}</strong></span><span>F1<strong>{metricValue(model.metrics, "f1_score")}</strong></span></div>
        </> : <Empty>Model information is not available from the API.</Empty>}
      </section>
    </div>
    <section className="panel table-panel"><div className="panel-heading"><div><h2>Recently flagged domains</h2><p>Grouped from suspicious and phishing scan records</p></div></div><DomainTable items={domains.slice(0, 6)} /></section>
  </>;
}

function TrendChart({ trend }) {
  const max = Math.max(1, ...trend.map((day) => day.phishing + day.suspicious + day.legitimate));
  const x = (index) => trend.length <= 1 ? 320 : 24 + (index / (trend.length - 1)) * 592;
  const y = (value) => 190 - (value / max) * 166;
  const points = (key) => trend.map((day, index) => `${x(index)},${y(day[key])}`).join(" ");
  return (
    <div className="trend-chart">
      <svg viewBox="0 0 640 210" role="img" aria-label="Daily phishing, suspicious, and legitimate scan counts for the last 14 days">
        {[0, 1, 2, 3].map((line) => <line key={line} className="chart-grid-line" x1="24" x2="616" y1={24 + line * 55} y2={24 + line * 55} />)}
        <polyline className="trend-line phishing-line" points={points("phishing")} />
        <polyline className="trend-line suspicious-line" points={points("suspicious")} />
        <polyline className="trend-line legitimate-line" points={points("legitimate")} />
      </svg>
      <div className="trend-labels">{trend.map((day) => <span key={day.date}>{new Date(`${day.date}T00:00:00`).toLocaleDateString(undefined, { day: "numeric", month: "short" })}</span>)}</div>
    </div>
  );
}

function DistributionChart({ overview, total }) {
  const phishing = overview?.phishing_detections || 0;
  const suspicious = overview?.suspicious_scans || 0;
  const legitimate = overview?.legitimate_scans || 0;
  const phishEnd = total ? (phishing / total) * 100 : 0;
  const suspiciousEnd = total ? phishEnd + (suspicious / total) * 100 : 0;
  const style = {
    background: total
      ? `conic-gradient(var(--color-danger) 0 ${phishEnd}%, var(--color-warning) ${phishEnd}% ${suspiciousEnd}%, var(--color-safe) ${suspiciousEnd}% 100%)`
      : "var(--color-surface-raised)"
  };
  return (
    <div className="distribution-content">
      <div className="donut-chart" style={style} role="img" aria-label={`Verdict distribution: ${phishing} phishing, ${suspicious} suspicious, ${legitimate} legitimate`}>
        <div><strong>{total.toLocaleString()}</strong><span>scans</span></div>
      </div>
      <div className="distribution-legend">
        <span><i className="red-dot" />Phishing<strong>{phishing.toLocaleString()}</strong></span>
        <span><i className="amber-dot" />Suspicious<strong>{suspicious.toLocaleString()}</strong></span>
        <span><i className="green-dot" />Legitimate<strong>{legitimate.toLocaleString()}</strong></span>
      </div>
    </div>
  );
}

function RecentScansTable({ items }) {
  return items.length ? (
    <div className="table-scroll"><table><thead><tr><th>Destination</th><th>Verdict</th><th>Risk</th><th>Scanned</th></tr></thead><tbody>
      {items.map((item) => <tr key={item.id}><td><strong className="domain-cell">{item.normalized_domain}</strong><small>{item.url_redacted}</small></td><td><Verdict value={item.verdict} /></td><td><Score value={item.risk_score} /></td><td>{dateTime(item.created_at)}</td></tr>)}
    </tbody></table></div>
  ) : <Empty>No scans have been recorded.</Empty>;
}

function Stat({ label, value, icon, tone = "" }) {
  return <div className="stat-card"><div className={`stat-icon ${tone}`}>{icon}</div><div><span>{label}</span><strong>{Number.isFinite(value) ? value.toLocaleString() : "—"}</strong></div><i className="stat-corner" /></div>;
}

function History({ data, page, setPage, filters, setFilters }) {
  const items = data?.items || [];
  const [draft, setDraft] = useState(filters);
  function applyFilters(event) {
    event.preventDefault();
    setPage(0);
    setFilters(draft);
  }
  function clearFilters() {
    const empty = { domain: "", verdict: "", risk_level: "" };
    setDraft(empty);
    setFilters(empty);
    setPage(0);
  }
  return <>
    <PageTitle eyebrow="DETECTION LOG" title="Scan history" description="Privacy-redacted URL records and the model explanation returned at scan time." />
    <section className="panel table-panel">
      <form className="table-toolbar" onSubmit={applyFilters}>
        <label>Exact domain<input value={draft.domain} onChange={(event) => setDraft((current) => ({ ...current, domain: event.target.value }))} placeholder="example.com" /></label>
        <label>Verdict<select value={draft.verdict} onChange={(event) => setDraft((current) => ({ ...current, verdict: event.target.value }))}><option value="">All verdicts</option><option value="phishing">Phishing</option><option value="suspicious">Suspicious</option><option value="legitimate">Legitimate</option></select></label>
        <label>Risk level<select value={draft.risk_level} onChange={(event) => setDraft((current) => ({ ...current, risk_level: event.target.value }))}><option value="">All risk levels</option><option value="high_risk">High risk</option><option value="suspicious">Suspicious</option><option value="low_risk">Low risk</option></select></label>
        <button className="button primary" type="submit">Apply filters</button>
        <button className="button secondary" type="button" onClick={clearFilters}>Clear</button>
      </form>
      <div className="table-meta"><span>{data?.total ?? "—"} recorded scans</span><span>Newest first · URLs are redacted at rest</span></div>
      {items.length ? <div className="table-scroll"><table><thead><tr><th>Destination</th><th>Verdict</th><th>Risk</th><th>Model</th><th>Explanation</th><th>Scanned</th></tr></thead>
        <tbody>{items.map((item) => <tr key={item.id}><td><strong className="domain-cell">{item.normalized_domain}</strong><small>{item.url_redacted}</small></td><td><Verdict value={item.verdict} /></td><td><Score value={item.risk_score} /></td><td>{item.model_version}</td><td className="reason-cell">{item.reasons?.length ? <details><summary>{item.reasons[0].explanation}</summary><ul>{item.reasons.map((reason, index) => <li key={`${reason.feature}-${index}`}>{reason.explanation}</li>)}</ul></details> : "No explanation recorded"}</td><td>{dateTime(item.created_at)}</td></tr>)}</tbody></table></div> : <Empty>No scans match the current filters.</Empty>}
      <Pagination total={data?.total || 0} page={page} setPage={setPage} />
    </section>
  </>;
}

function FlaggedDomains({ data, page, setPage }) {
  const items = data?.items || [];
  const [query, setQuery] = useState("");
  const filteredItems = items.filter((item) => item.domain.toLowerCase().includes(query.trim().toLowerCase()));
  return <>
    <PageTitle eyebrow="THREAT INTELLIGENCE" title="Flagged domains" description="Domains grouped from real phishing and suspicious scan outcomes." />
    <section className="panel table-panel">
      <div className="domain-search-row"><label>Filter loaded page<input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search domains on this page" /></label></div>
      <div className="table-meta"><span>{data?.total ?? "—"} domains</span><span>Search applies to this page · newest observed first</span></div>
      <DomainTable items={filteredItems} /><Pagination total={data?.total || 0} page={page} setPage={setPage} />
    </section>
  </>;
}

function Pagination({ total, page, setPage }) {
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const firstItem = total ? page * PAGE_SIZE + 1 : 0;
  const lastItem = Math.min((page + 1) * PAGE_SIZE, total);
  return <div className="pagination">
    <span>{firstItem}–{lastItem} of {total}</span>
    <div><button className="text-button" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button><span>Page {page + 1} of {pageCount}</span><button className="text-button" disabled={page + 1 >= pageCount} onClick={() => setPage(page + 1)}>Next</button></div>
  </div>;
}

function DomainTable({ items }) {
  return items.length ? <div className="table-scroll"><table><thead><tr><th>Domain</th><th>Max risk</th><th>Observed scans</th><th>Last seen</th></tr></thead><tbody>
    {items.map((item) => <tr key={item.domain}><td><strong className="domain-cell">{item.domain}</strong></td><td><Score value={item.max_risk_score} /></td><td>{item.scan_count}</td><td>{dateTime(item.last_seen)}</td></tr>)}
  </tbody></table></div> : <Empty>No flagged domains in the available scan records.</Empty>;
}

function Overrides({ items, perform, token }) {
  const [query, setQuery] = useState("");
  const filtered = items.filter((item) => `${item.domain} ${item.action} ${item.reason}`.toLowerCase().includes(query.trim().toLowerCase()));
  return <>
    <PageTitle eyebrow="POLICY CONTROLS" title="Allow / block management" description="Manage exact-domain overrides and explicitly scoped subdomain rules." />
    <section className="panel form-panel">
      <div className="panel-heading"><div><h2>Add a domain rule</h2><p>Rules are validated and audited by the backend.</p></div></div>
      <form className="inline-form" onSubmit={(event) => {
        event.preventDefault();
        const formElement = event.currentTarget;
        const form = new FormData(event.currentTarget);
        const body = { domain: form.get("domain"), action: form.get("action"), reason: form.get("reason"), include_subdomains: form.get("include_subdomains") === "on" };
        perform(async () => {
          await api("/api/v1/overrides", token, { method: "POST", body: JSON.stringify(body) });
          formElement.reset();
        }, "Domain rule saved. Matching scan caches were invalidated.");
      }}>
        <label>Domain<input name="domain" placeholder="example.com" required maxLength="255" /></label>
        <label>Action<select name="action"><option value="block">Block</option><option value="allow">Allow</option></select></label>
        <label className="reason-input">Reason<input name="reason" placeholder="Why this rule is needed" required minLength="3" maxLength="500" /></label>
        <label className="check-label"><input type="checkbox" name="include_subdomains" /> Include subdomains</label>
        <button className="button primary">Save rule</button>
      </form>
    </section>
    <section className="panel table-panel">
      <div className="domain-search-row"><label>Search rules<input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Domain, action, or reason" /></label></div>
      <div className="table-meta"><span>{filtered.length} of {items.length} rules</span><span>Including expired rules for review</span></div>
      {filtered.length ? <div className="table-scroll"><table><thead><tr><th>Domain</th><th>Action</th><th>Scope</th><th>Reason</th><th>Expires</th><th /></tr></thead><tbody>
        {filtered.map((item) => <tr key={item.id}><td><strong className="domain-cell">{item.domain}</strong></td><td><span className={`state-pill ${item.action === "block" ? "bad" : "good"}`}>{item.action.toUpperCase()}</span></td><td>{item.include_subdomains ? "Domain + subdomains" : "Exact domain"}</td><td>{item.reason}</td><td>{dateTime(item.expires_at)}</td><td><button className="text-button danger-text" onClick={() => {
          if (window.confirm(`Remove the ${item.action} rule for ${item.domain}?`)) {
            perform(() => api(`/api/v1/overrides/${item.id}`, token, { method: "DELETE" }), "Domain rule removed.");
          }
        }}>Remove</button></td></tr>)}
      </tbody></table></div> : <Empty>No allowlist or blocklist rules are configured.</Empty>}
    </section>
  </>;
}

function Reports({ data, page, setPage, perform, token, statusFilter, setStatusFilter }) {
  const reports = data?.items || [];
  const [corrections, setCorrections] = useState({});
  const correctionFor = (id) => corrections[id] || "";
  return <>
    <PageTitle eyebrow="USER FEEDBACK" title="False-positive reports" description="Confirm a corrected binary label before including a report in a future training run." />
    <section className="panel table-panel">
      <div className="report-filter-row"><label>Review status<select value={statusFilter} onChange={(event) => { setStatusFilter(event.target.value); setPage(0); }}><option value="">All reports</option><option value="open">Open</option><option value="reviewed">Reviewed</option><option value="accepted">Accepted</option><option value="dismissed">Dismissed</option></select></label></div>
      <div className="table-meta"><span>{data?.total ?? "—"} reports</span><span>Newest first · only analyst-accepted corrections train candidates</span></div>
      {reports.length ? <div className="report-list">{reports.map((report) => <article className="report-card" key={report.id}>
        <div className="report-top"><strong>{report.normalized_domain}</strong><Verdict value={report.reported_verdict} /><span className="report-status">{report.status}</span><time>{dateTime(report.created_at)}</time></div>
        <p>{report.user_reason}</p><small className="muted">{report.url_redacted}</small>
        {report.corrected_verdict && <p className="corrected-label">Analyst-confirmed label: <strong>{report.corrected_verdict}</strong></p>}
        {report.status === "open" && <div className="report-actions">
          <label className="correction-select">Correct verdict<select value={correctionFor(report.id)} onChange={(event) => setCorrections((current) => ({ ...current, [report.id]: event.target.value }))}><option value="">Choose a label</option><option value="legitimate">Legitimate</option><option value="phishing">Phishing</option></select></label>
          <button className="text-button" disabled={!correctionFor(report.id)} onClick={() => perform(() => api(`/api/v1/admin/reports/${report.id}`, token, { method: "PATCH", body: JSON.stringify({ status: "accepted", corrected_verdict: correctionFor(report.id) }) }), "Report accepted with an analyst-confirmed label.")}>Accept with label</button>
          <button className="text-button" onClick={() => perform(() => api(`/api/v1/admin/reports/${report.id}`, token, { method: "PATCH", body: JSON.stringify({ status: "reviewed" }) }), "Report marked reviewed.")}>Mark reviewed</button>
          <button className="text-button danger-text" onClick={() => perform(() => api(`/api/v1/admin/reports/${report.id}`, token, { method: "PATCH", body: JSON.stringify({ status: "dismissed" }) }), "Report dismissed.")}>Dismiss</button>
        </div>}
      </article>)}</div> : <Empty>No user reports need review.</Empty>}
      <Pagination total={data?.total || 0} page={page} setPage={setPage} />
    </section>
  </>;
}

function Performance({ active }) {
  const metrics = active?.metrics;
  const tm = metrics?.test_metrics || {};
  const cv = metrics?.cross_validation || {};
  return <>
    <PageTitle eyebrow="MODEL QUALITY" title="Model performance" description="Evaluation metrics loaded from the active model's persisted training report." />
    <section className="panel model-summary"><div><span className={`state-pill ${active?.loaded ? "good" : "bad"}`}>{active?.loaded ? "ACTIVE · LOADED" : "MODEL UNAVAILABLE"}</span><h2>{active?.name || "Active model not available"}</h2><p>Version {active?.version || "—"} · {metrics?.split_strategy || "No evaluation metadata"}</p></div></section>
    <div className="metric-grid">
      {["accuracy", "precision", "recall", "f1_score", "roc_auc", "pr_auc"].map((key) => <div className="metric-card" key={key}><span>{key.replace("_", " ").toUpperCase()}</span><strong>{Number.isFinite(tm[key]) ? `${(tm[key] * 100).toFixed(2)}%` : "Not reported"}</strong><small>Held-out evaluation</small></div>)}
    </div>
    <section className="panel detail-panel"><h2>Evaluation details</h2><div className="detail-grid"><span>Evaluation date<strong>{metrics?.trained_at ? dateTime(metrics.trained_at) : "Not reported"}</strong></span><span>Features<strong>{metrics?.feature_count ?? "Not reported"}</strong></span><span>Cross-validation F1<strong>{Number.isFinite(cv.f1_mean) ? `${(cv.f1_mean * 100).toFixed(2)}% ± ${((cv.f1_std || 0) * 100).toFixed(2)}%` : "Not reported"}</strong></span><span>Split strategy<strong>{metrics?.split_strategy || "Not reported"}</strong></span></div>
      {tm.confusion_matrix ? <p className="muted">Confusion matrix: {JSON.stringify(tm.confusion_matrix)}</p> : <p className="muted">Confusion matrix was not reported for this model.</p>}
      {!metrics && <Empty>No evaluation metrics are available from the active model.</Empty>}
    </section>
    <section className="panel detail-panel"><h2>Operational monitoring</h2><p className="muted">The current API does not expose prediction latency or data-drift / PSI measurements. These metrics are intentionally not estimated or fabricated.</p></section>
  </>;
}

function Versions({ models, perform, token }) {
  const versions = models?.versions || [];
  return <>
    <PageTitle eyebrow="MODEL REGISTRY" title="Model versions" description="Registered candidates remain inactive until an administrator explicitly approves deployment." />
    <section className="panel table-panel"><div className="table-meta"><span>{versions.length} registered versions</span><span>Current artifact: {models?.active_model?.version || "—"}</span></div>
      {versions.length ? <div className="table-scroll"><table><thead><tr><th>Version</th><th>Model</th><th>Status</th><th>F1</th><th>Recall</th><th>Created</th><th /></tr></thead><tbody>
        {versions.map((item) => <tr key={item.id}><td><strong>{item.version}</strong></td><td>{item.model_name}</td><td><span className={`state-pill ${item.is_active ? "good" : "neutral"}`}>{item.is_active ? "ACTIVE" : "CANDIDATE"}</span></td><td>{metricValue(item.metrics, "f1_score")}</td><td>{metricValue(item.metrics, "recall")}</td><td>{dateTime(item.trained_at)}</td><td>{!item.is_active && <button className="text-button" onClick={() => {
          if (window.confirm(`Activate ${item.version}? The API compares held-out F1 and recall before replacing the active artifact.`)) {
            perform(() => api(`/api/v1/admin/models/${item.id}/activate`, token, { method: "POST" }), `Model ${item.version} activated.`);
          }
        }}>Approve & activate</button>}</td></tr>)}
      </tbody></table></div> : <Empty>No candidate versions have been registered yet. Retraining creates a candidate; it does not activate it.</Empty>}
    </section>
  </>;
}

function Retraining({ jobs, perform, token, refresh, setNotice, setError }) {
  const [job, setJob] = useState(jobs?.items?.[0] || null);
  const [submitting, setSubmitting] = useState(false);
  useEffect(() => {
    setJob(jobs?.items?.[0] || null);
  }, [jobs?.items?.[0]?.id, jobs?.items?.[0]?.status]);
  useEffect(() => {
    if (!job?.id || !["queued", "running"].includes(job.status)) return;
    const timer = setInterval(async () => {
      try {
        const status = await api(`/api/v1/admin/retraining/${job.id}`, token);
        setJob(status);
        if (status.status === "candidate_ready") {
          setNotice(`Candidate ${status.candidate_version} is ready for review; the active model was not replaced.`);
          refresh();
        } else if (status.status === "failed") {
          setError(status.message);
        }
      } catch (pollError) {
        setError(pollError.message);
      }
    }, 2500);
    return () => clearInterval(timer);
  }, [job?.id, job?.status, token, refresh, setNotice, setError]);

  async function start(event) {
    event.preventDefault();
    const reason = new FormData(event.currentTarget).get("reason");
    setSubmitting(true);
    try {
      const started = await api("/api/v1/admin/retraining", token, { method: "POST", body: JSON.stringify({ reason }) });
      setJob(started);
      setNotice("Retraining job queued. The active model remains unchanged.");
      event.currentTarget.reset();
    } catch (startError) {
      setError(startError.message);
    } finally {
      setSubmitting(false);
    }
  }
  return <>
    <PageTitle eyebrow="CONTROLLED DEPLOYMENT" title="Retraining management" description="Build and evaluate an inactive candidate from local training data, then review it in Model versions." />
    <div className="content-grid">
      <section className="panel form-panel"><div className="panel-heading"><div><h2>Start a candidate run</h2><p>Uses existing local datasets; does not fetch suspicious sites.</p></div></div>
        <form className="stack-form" onSubmit={start}><label>Reason for retraining<textarea name="reason" minLength="3" maxLength="500" required placeholder="Describe the approved dataset or model change" /></label><button className="button primary" disabled={submitting || (job && ["queued", "running"].includes(job.status))}>{submitting ? "Starting…" : "Start retraining"}</button></form>
        <p className="fine-print">Training may take a long time. A successful run registers a candidate only; model activation is a separate, audited action.</p>
      </section>
      <section className="panel job-panel"><div className="panel-heading"><div><h2>Latest job</h2><p>Persisted by the API</p></div></div>
        {job ? <><div className="job-state"><span className={`state-pill ${job.status === "failed" ? "bad" : job.status === "candidate_ready" ? "good" : "neutral"}`}>{job.status.replace("_", " ").toUpperCase()}</span><small>{dateTime(job.created_at)}</small></div><p>{job.message}</p>{job.candidate_version && <p>Candidate version <strong>{job.candidate_version}</strong></p>}{job.log_tail && <details><summary>Training log tail</summary><pre>{job.log_tail}</pre></details>}</> : <Empty>No retraining job has been recorded.</Empty>}
      </section>
    </div>
    <section className="panel table-panel"><div className="table-meta"><span>{jobs?.total ?? 0} persisted jobs</span><span>Most recent first</span></div>
      {jobs?.items?.length ? <div className="table-scroll"><table><thead><tr><th>Status</th><th>Requested by</th><th>Reason</th><th>Candidate</th><th>Created</th></tr></thead><tbody>
        {jobs.items.map((item) => <tr key={item.id}><td><span className={`state-pill ${item.status === "failed" ? "bad" : item.status === "candidate_ready" ? "good" : "neutral"}`}>{item.status.replace("_", " ").toUpperCase()}</span></td><td>{item.requested_by}</td><td>{item.reason}</td><td>{item.candidate_version || "—"}</td><td>{dateTime(item.created_at)}</td></tr>)}
      </tbody></table></div> : <Empty>No persisted retraining jobs are available.</Empty>}
    </section>
    <section className="panel workflow-panel"><h2>Deployment workflow</h2><div className="workflow-steps"><span>Approved local data</span><i>→</i><span>Train candidate</span><i>→</i><span>Evaluate against active</span><i>→</i><span>Admin approval</span><i>→</i><span>Activate</span></div><p className="muted">Candidate activation is blocked if held-out F1 or recall is below the active model's reported metric.</p></section>
  </>;
}

function Verdict({ value }) {
  return <span className={`verdict ${value === "phishing" ? "verdict-red" : value === "suspicious" ? "verdict-amber" : "verdict-green"}`}>{value}</span>;
}

function Score({ value }) {
  return <span className={`score ${value >= 70 ? "score-red" : value >= 30 ? "score-amber" : "score-green"}`}>{value ?? "—"}<small>/100</small></span>;
}

function Empty({ children }) {
  return <div className="empty-state"><span>⌁</span><p>{children}</p></div>;
}

export default App;
