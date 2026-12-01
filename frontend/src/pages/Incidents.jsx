import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  RefreshCw,
  Search,
  ShieldAlert,
  ClipboardList,
  Play,
} from "lucide-react";
import api from "../api";

const statusOptions = [
  "open",
  "investigating",
  "resolved",
  "false_positive",
];

function formatDate(value) {
  if (!value) return "—";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";

  return date.toLocaleString();
}

function severityClass(value) {
  return String(value || "unknown").toLowerCase();
}

export default function Incidents({
  userRole,
  onOpenInvestigation,
}) {
  const [incidents, setIncidents] = useState([]);
  const [notes, setNotes] = useState([]);
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [filter, setFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [note, setNote] = useState("");
  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const canManage = ["admin", "analyst"].includes(userRole);

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const params = filter === "all" ? {} : { status: filter };
      const response = await api.get("/incidents", { params });
      setIncidents(response.data);
      setNotes((await api.get("/notifications?limit=10")).data);
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Could not load incidents. Please check the backend."
      );
    } finally {
      setLoading(false);
    }
  }, [filter]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  async function openIncident(id) {
    setDetailLoading(true);
    setError("");
    setSuccess("");

    try {
      const response = await api.get(`/incidents/${id}`);
      setSelectedIncident(response.data);
      setNote(response.data.resolution_note || "");
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Could not load incident details."
      );
    } finally {
      setDetailLoading(false);
    }
  }

  async function updateStatus(nextStatus) {
    if (!selectedIncident || !canManage) return;

    setActionLoading(true);
    setError("");
    setSuccess("");

    try {
      const response = await api.patch(
        `/incidents/${selectedIncident.id}`,
        {
          status: nextStatus,
          note,
        }
      );

      setSelectedIncident((current) => ({
        ...current,
        ...response.data,
      }));

      setSuccess("Incident status updated successfully.");
      await loadIncidents();
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Could not update incident status."
      );
    } finally {
      setActionLoading(false);
    }
  }

  async function startInvestigation() {
    if (!selectedIncident || !canManage) return;

    setActionLoading(true);
    setError("");
    setSuccess("");

    try {
      const response = await api.post(
        `/incidents/${selectedIncident.id}/investigate`
      );

      setSuccess(
        `Investigation #${response.data.investigation_id} started.`
      );

      await openIncident(selectedIncident.id);
      await loadIncidents();

      if (onOpenInvestigation) {
        onOpenInvestigation(response.data.investigation_id);
      }
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Could not start the investigation."
      );
    } finally {
      setActionLoading(false);
    }
  }

  const visibleIncidents = incidents.filter((incident) => {
    const query = search.trim().toLowerCase();

    if (!query) return true;

    return [
      incident.title,
      incident.category,
      incident.source_ip,
      String(incident.id),
    ].some((value) =>
      String(value || "").toLowerCase().includes(query)
    );
  });

  return (
    <section className="feature-page incidents-page">
      <div className="feature-page-header">
        <div>
          <p className="eyebrow">SECURITY OPERATIONS</p>
          <h2>Incident Management</h2>
          <p className="feature-description">
            Review grouped security detections, manage incident
            status, and launch AI-powered investigations.
          </p>
        </div>

        <button
          className="secondary-button"
          onClick={loadIncidents}
          disabled={loading}
        >
          <RefreshCw size={17} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="notice error-notice">
          <AlertTriangle size={18} />
          <span>{error}</span>
        </div>
      )}

      {success && (
        <div className="notice success-notice">
          <Activity size={18} />
          <span>{success}</span>
        </div>
      )}

      <div className="incident-toolbar">
        <div className="incident-filters">
          {["all", ...statusOptions].map((status) => (
            <button
              key={status}
              className={`filter-button ${
                filter === status ? "active" : ""
              }`}
              onClick={() => setFilter(status)}
            >
              {status === "all"
                ? "All incidents"
                : status.replace("_", " ")}
            </button>
          ))}
        </div>

        <label className="incident-search">
          <Search size={17} />
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search incidents..."
          />
        </label>
      </div>

      <div className="incident-layout">
        <div className="incident-list-panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">ORGANIZATION INCIDENTS</p>
              <h3>Incident queue</h3>
            </div>
            <span className="incident-count">
              {visibleIncidents.length} records
            </span>
          </div>

          {loading ? (
            <div className="feature-empty">
              Loading incidents...
            </div>
          ) : visibleIncidents.length === 0 ? (
            <div className="feature-empty">
              <ShieldAlert size={30} />
              <h3>No incidents found</h3>
              <p>
                No incidents match the selected filter or search.
              </p>
            </div>
          ) : (
            <div className="incident-cards">
              {visibleIncidents.map((incident) => (
                <button
                  type="button"
                  key={incident.id}
                  className={`incident-card ${
                    selectedIncident?.id === incident.id
                      ? "selected"
                      : ""
                  }`}
                  onClick={() => openIncident(incident.id)}
                >
                  <div className="incident-card-top">
                    <span className="incident-id">
                      INCIDENT #{incident.id}
                    </span>
                    <span
                      className={`severity-badge ${severityClass(
                        incident.severity
                      )}`}
                    >
                      {incident.severity || "Unknown"}
                    </span>
                  </div>

                  <h4>{incident.title || incident.category}</h4>

                  <p className="incident-category">
                    {incident.category || "Uncategorized"}
                  </p>

                  <div className="incident-card-meta">
                    <span>
                      <strong>Source:</strong>{" "}
                      {incident.source_ip || "Unknown"}
                    </span>
                    <span>
                      <strong>Detections:</strong>{" "}
                      {incident.detection_count ?? 0}
                    </span>
                  </div>

                  <div className="incident-card-bottom">
                    <span
                      className={`incident-status status-${severityClass(
                        incident.status
                      )}`}
                    >
                      {String(incident.status || "unknown").replace(
                        "_",
                        " "
                      )}
                    </span>
                    <span className="incident-risk">
                      Risk: {incident.risk_score ?? "—"}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>

        <aside className="incident-detail-panel">
          {!selectedIncident ? (
            <div className="feature-empty detail-placeholder">
              <ClipboardList size={34} />
              <h3>Incident details</h3>
              <p>
                Select an incident to inspect its detections,
                timeline, and available actions.
              </p>
            </div>
          ) : detailLoading ? (
            <div className="feature-empty">
              Loading incident details...
            </div>
          ) : (
            <>
              <div className="panel-heading">
                <div>
                  <p className="eyebrow">
                    INCIDENT #{selectedIncident.id}
                  </p>
                  <h3>{selectedIncident.title}</h3>
                </div>
                <span
                  className={`severity-badge ${severityClass(
                    selectedIncident.severity
                  )}`}
                >
                  {selectedIncident.severity}
                </span>
              </div>

              <div className="incident-detail-grid">
                <div>
                  <span>Category</span>
                  <strong>
                    {selectedIncident.category || "Unknown"}
                  </strong>
                </div>
                <div>
                  <span>Source IP</span>
                  <strong>
                    {selectedIncident.source_ip || "Unknown"}
                  </strong>
                </div>
                <div>
                  <span>Risk score</span>
                  <strong>
                    {selectedIncident.risk_score ?? "—"}/100
                  </strong>
                </div>
                <div>
                  <span>Detection count</span>
                  <strong>
                    {selectedIncident.detection_count ?? 0}
                  </strong>
                </div>
                <div>
                  <span>First seen</span>
                  <strong>
                    {formatDate(selectedIncident.first_seen)}
                  </strong>
                </div>
                <div>
                  <span>Last seen</span>
                  <strong>
                    {formatDate(selectedIncident.last_seen)}
                  </strong>
                </div>
              </div>

              <div className="incident-detail-section">
                <h4>Incident status</h4>
                <span
                  className={`incident-status status-${severityClass(
                    selectedIncident.status
                  )}`}
                >
                  {String(selectedIncident.status).replace("_", " ")}
                </span>
              </div>

              {canManage && (
                <div className="incident-detail-section">
                  <label htmlFor="incident-note">
                    Analyst resolution note
                  </label>
                  <textarea
                    id="incident-note"
                    value={note}
                    onChange={(event) => setNote(event.target.value)}
                    placeholder="Add an investigation or resolution note..."
                    rows={3}
                  />

                  <label htmlFor="incident-status">
                    Update status
                  </label>
                  <select
                    id="incident-status"
                    value={selectedIncident.status}
                    disabled={actionLoading}
                    onChange={(event) =>
                      updateStatus(event.target.value)
                    }
                  >
                    {statusOptions.map((status) => (
                      <option key={status} value={status}>
                        {status.replace("_", " ")}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div className="incident-detail-section">
                <div className="section-heading-row">
                  <h4>Linked detections</h4>
                  <span>
                    {selectedIncident.detections?.length || 0}
                  </span>
                </div>

                {selectedIncident.detections?.length ? (
                  <div className="linked-detections">
                    {selectedIncident.detections.map((detection) => (
                      <div
                        className="linked-detection"
                        key={detection.id}
                      >
                        <div>
                          <strong>{detection.label}</strong>
                          <span>
                            {detection.detector || "Unknown detector"}
                          </span>
                        </div>
                        <div>
                          <span
                            className={`severity-badge ${severityClass(
                              detection.severity
                            )}`}
                          >
                            {detection.severity}
                          </span>
                          <small>
                            {(
                              Number(detection.confidence || 0) * 100
                            ).toFixed(0)}%
                          </small>
                        </div>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="muted-text">
                    No linked detections are available.
                  </p>
                )}
              </div>

              <div className="incident-detail-section">
                <h4>Latest investigation</h4>

                {selectedIncident.latest_investigation ? (
                  <div className="latest-investigation">
                    <span>
                      Investigation #
                      {selectedIncident.latest_investigation.id}
                    </span>
                    <strong>
                      {selectedIncident.latest_investigation.status}
                    </strong>
                    <span>
                      Review:{" "}
                      {selectedIncident.latest_investigation.review_status}
                    </span>
                    <button
                      className="secondary-button"
                      onClick={() =>
                        onOpenInvestigation?.(
                          selectedIncident.latest_investigation.id
                        )
                      }
                    >
                      View investigation
                    </button>
                  </div>
                ) : (
                  <p className="muted-text">
                    No investigation has been started for this incident.
                  </p>
                )}
              </div>

              {canManage && (
                <button
                  className="primary-button investigation-button"
                  onClick={startInvestigation}
                  disabled={actionLoading}
                >
                  <Play size={17} />
                  {actionLoading
                    ? "Please wait..."
                    : "Start AI investigation"}
                </button>
              )}
            </>
          )}
        </aside>
      </div>
            <div className="card">
        <h3>Recent alerts</h3>
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Type</th>
              <th>Severity</th>
              <th>Incident</th>
              <th>Delivered</th>
            </tr>
          </thead>
          <tbody>
            {notes.map((n) => (
              <tr key={n.id}>
                <td>{String(n.time).slice(0, 19).replace("T", " ")}</td>
                <td>{n.kind}</td>
                <td>{n.severity}</td>
                <td>#{n.incident_id}</td>
                <td>{n.delivered ? "✓" : "✗"}</td>
              </tr>
            ))}
            {notes.length === 0 && (
              <tr>
                <td colSpan="5" className="muted">
                  No alerts yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
