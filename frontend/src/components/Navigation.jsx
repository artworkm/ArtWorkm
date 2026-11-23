const navigationItems = [
  { id: "overview", label: "Overview", number: "01" },
  { id: "incidents", label: "Incidents", number: "02" },
  { id: "investigations", label: "Investigations", number: "03" },
  { id: "api-keys", label: "API Keys", number: "04" },
  { id: "detection-analysis", label: "Detection Analysis", number: "05" },
];

export default function Navigation({ activePage, onNavigate }) {
  return (
    <nav className="main-navigation" aria-label="Main navigation">
      {navigationItems.map((item) => (
        <button
          key={item.id}
          type="button"
          className={`navigation-button ${
            activePage === item.id ? "active" : ""
          }`}
          onClick={() => onNavigate(item.id)}
          aria-current={activePage === item.id ? "page" : undefined}
        >
          <span className="navigation-number">{item.number}</span>
          <span>{item.label}</span>
        </button>
      ))}
    </nav>
  );
}
