import Sidebar from "./Sidebar";

export default function Layout({
  me,
  activePage,
  onNavigate,
  onLogout,
  children,
}) {
  return (
    <main className="dashboard-shell">
      <div className="ambient ambient-one" />
      <div className="ambient ambient-two" />

      <div className="dashboard-content">
        <header className="topbar">
          <div className="brand">
            <div className="brand-mark">
              <span>✦</span>
            </div>

            <div>
              <h1>
                Sentinel<span>AI</span>
              </h1>
              <p>INTELLIGENT THREAT MONITORING</p>
            </div>
          </div>

          <div className="topbar-right">
            <div className="system-status">
              <span className="status-dot" />
              <span>Monitoring</span>
            </div>

            <div className="account-info">
              <div className="avatar">
                {(me?.email || "U").charAt(0).toUpperCase()}
              </div>

              <div className="account-text">
                <strong>{me?.email || "Account"}</strong>
                <span>
                  Organization #{me?.org_id ?? "—"}
                </span>
              </div>
            </div>

            <button className="logout-button" onClick={onLogout}>
              Log out
            </button>
          </div>
        </header>

        <div className="app-layout">
          <Sidebar
            activePage={activePage}
            onNavigate={onNavigate}
          />

          <section className="page-content">
            {children}
          </section>
        </div>

        <footer className="dashboard-footer">
          <span>✦ SentinelAI</span>
          <span>Intelligent security. Clear visibility.</span>
        </footer>
      </div>
    </main>
  );
}
