const navigationItems = [
  { id: "overview", label: "Overview", number: "01" },
  { id: "incidents", label: "Incidents", number: "02" },
  { id: "investigations", label: "Investigations", number: "03" },
  { id: "api-keys", label: "API Keys", number: "04" },
  { id: "detection-analysis", label: "Detection Analysis", number: "05" },
];

export default function Sidebar({ activePage, onNavigate }) {
  return (
    <aside className="sidebar">
      <div className="sidebar-heading">
        <p className="eyebrow">WORKSPACE</p>
        <span>Security Operations</span>
      </div>

      <nav className="sidebar-navigation" aria-label="Main navigation">
        {navigationItems.map((item) => (
          <button
            key={item.id}
            type="button"
            className={`sidebar-link ${
              activePage === item.id ? "active" : ""
            }`}
            onClick={() => onNavigate(item.id)}
            aria-current={activePage === item.id ? "page" : undefined}
          >
            <span className="sidebar-link-number">{item.number}</span>
            <span>{item.label}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar-footer">
        <span className="sidebar-status-dot" />
        <span>SentinelAI System</span>
      </div>
    </aside>
  );
}
