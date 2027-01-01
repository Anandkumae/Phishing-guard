import { useEffect, useState } from "react";

const NAV_ITEMS = [
  ["overview", "Dashboard", "◫"],
  ["scanner", "URL scanner", "⌕"],
  ["history", "Scan history", "◷"],
  ["domains", "Threat intelligence", "◉"],
  ["overrides", "Domain management", "⊞"],
  ["reports", "False-positive reports", "⚑"],
  ["performance", "Model performance", "⌁"],
  ["versions", "Model versions", "⧉"],
  ["retraining", "Model retraining", "↻"],
  ["settings", "Settings", "⚙"]
];

function NavigationItem({ item, active, onClick, count }) {
  const [id, label, icon] = item;
  return (
    <button
      key={id}
      type="button"
      title={label}
      aria-label={label}
      aria-current={active ? "page" : undefined}
      className={`nav-item ${active ? "active" : ""}`}
      onClick={() => onClick(id)}
    >
      <span className="nav-icon" aria-hidden="true">{icon}</span>
      <span className="nav-label">{label}</span>
      {count > 0 && <span className="nav-count">{count}</span>}
    </button>
  );
}

function Sidebar({ page, username, apiConnected, reportCount, onLogout, open, onNavigate }) {
  return (
    <aside className={`sidebar ${open ? "mobile-open" : ""}`}>
      <div className="brand-lockup">
        <span className="brand-icon" aria-hidden="true">PG</span>
        <span>PHISHING GUARD<small>THREAT OPERATIONS</small></span>
      </div>
      <div className="workspace-label">SECURITY WORKSPACE</div>
      <nav aria-label="Main navigation">
        {NAV_ITEMS.map((item) => (
          <NavigationItem
            key={item[0]}
            item={item}
            active={page === item[0]}
            onClick={onNavigate}
            count={item[0] === "reports" ? reportCount : 0}
          />
        ))}
      </nav>
      <div className="sidebar-bottom">
        <div className="api-state" role="status">
          <span className={`pulse ${apiConnected ? "" : "offline"}`} />
          API {apiConnected ? "connected" : "unavailable"}
        </div>
        <div className="user-card">
          <div className="avatar" aria-hidden="true">{username.slice(0, 1).toUpperCase()}</div>
          <div><strong>{username}</strong><small>Administrator</small></div>
          <button className="sidebar-sign-out" type="button" onClick={onLogout}>Sign out</button>
        </div>
      </div>
    </aside>
  );
}

function Topbar({ page, theme, onThemeToggle, onRefresh, onMenuToggle, navOpen }) {
  const pageTitle = NAV_ITEMS.find(([id]) => id === page)?.[1] || "Dashboard";
  const nextTheme = theme === "dark" ? "light" : "dark";
  return (
    <header className="topbar">
      <div className="topbar-title"><button className="menu-toggle" type="button" aria-label={navOpen ? "Close navigation menu" : "Open navigation menu"} aria-expanded={navOpen} onClick={onMenuToggle}>☰</button><span><span className="breadcrumb">Security / </span><strong>{pageTitle}</strong></span></div>
      <div className="top-actions">
        <span className="last-updated">Live API data</span>
        {!["scanner", "settings"].includes(page) && <button className="icon-button" type="button" title="Refresh data" aria-label="Refresh data" onClick={onRefresh}>↻</button>}
        <button
          className="icon-button theme-toggle"
          type="button"
          title={`Switch to ${nextTheme} theme`}
          aria-label={`Switch to ${nextTheme} theme`}
          aria-pressed={theme === "light"}
          onClick={onThemeToggle}
        >
          <span aria-hidden="true">{theme === "dark" ? "☼" : "☾"}</span>
        </button>
      </div>
    </header>
  );
}

export function PageHeader({ eyebrow, title, description, action }) {
  return (
    <div className="page-title">
      <div>
        <p className="kicker">{eyebrow}</p>
        <h1>{title}</h1>
        <p className="muted">{description}</p>
      </div>
      {action}
    </div>
  );
}

export default function AppLayout({
  page,
  setPage,
  username,
  apiConnected,
  reportCount,
  onLogout,
  theme,
  onThemeToggle,
  onRefresh,
  children
}) {
  const [navOpen, setNavOpen] = useState(false);

  useEffect(() => {
    if (!navOpen) return undefined;
    const closeOnEscape = (event) => {
      if (event.key === "Escape") setNavOpen(false);
    };
    document.addEventListener("keydown", closeOnEscape);
    return () => document.removeEventListener("keydown", closeOnEscape);
  }, [navOpen]);

  function navigate(nextPage) {
    setPage(nextPage);
    setNavOpen(false);
  }

  return (
    <div className="app-shell">
      <Sidebar
        page={page}
        username={username}
        apiConnected={apiConnected}
        reportCount={reportCount}
        onLogout={onLogout}
        open={navOpen}
        onNavigate={navigate}
      />
      {navOpen && <button className="sidebar-overlay" type="button" aria-label="Close navigation menu" onClick={() => setNavOpen(false)} />}
      <main className="main-area">
        <Topbar page={page} theme={theme} onThemeToggle={onThemeToggle} onRefresh={onRefresh} onMenuToggle={() => setNavOpen((open) => !open)} navOpen={navOpen} />
        <section className="page-content">{children}</section>
      </main>
    </div>
  );
}

export { NAV_ITEMS, NavigationItem, Sidebar, Topbar };

