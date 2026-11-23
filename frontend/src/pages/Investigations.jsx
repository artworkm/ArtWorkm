
import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileText,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import api from "../api";

function formatDate(value) {
  if (!value) return "—";

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";

  return date.toLocaleString();
}

function riskClass(level) {
  return String(level || "unknown").toLowerCase();
}

function displayValue(value) {
  if (value === null || value === undefined || value === "") {
    return "Not available";
  }

  if (typeof value === "object") {
    try {
      return JSON.stringify(value, null, 2);
    } catch {
      return "Unable to display this value";
    }
  }

  return String(value);
}

export default function Investigations({
  investigationId,
  userRole,
}) {
  const [investigation, setInvestigation] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [reviewNote, setReviewNote] = useState("");
  const [reviewLoading, setReviewLoading] = useState(false);
  const [success, setSuccess] = useState("");

  const loadInvestigation = useCallback(async () => {
    if (!investigationId) {
      setInvestigation(null);
      return;
    }

    setLoading(true);
    setError("");

    try {
      const response = await api.get(
        `/investigations/${investigationId}`
      );

      setInvestigation(response.data);
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Could not load this investigation."
      );
    } finally {
      setLoading(false);
    }
  }, [investigationId]);

  useEffect(() => {
    loadInvestigation();
  }, [loadInvestigation]);

  async function submitReview(decision) {
    if (!investigation) return;

    setReviewLoading(true);
    setError("");
    setSuccess("");

    try {
      await api.post(
        `/investigations/${investigation.id}/review`,
        {
          decision,
          note: reviewNote.trim() || null,
        }
      );

      setSuccess(
        `Investigation review recorded: ${decision}.`
      );

      setReviewNote("");
      await loadInvestigation();
    } catch (err) {
      setError(
        err.response?.data?.detail ||
        "Could not submit the investigation review."
      );
    } finally {
      setReviewLoading(false);
    }
  }

  if (!investigationId) {
    return (
      <section className="feature-page">
        <div className="feature-page-header">
          <div>
            <p className="eyebrow">INVESTIGATION CENTER</p>
            <h2>Investigations</h2>
            <p className="feature-description">
              Review AI-assisted security investigations, risk
              assessments, recommendations and agent activity.
            </p>
          </div>
        </div>

        <div className="panel investigation-empty">
          <FileText size={38} />
          <h3>No investigation selected</h3>
          <p>
            Open the Incidents page and select an incident.
            You can start an investigation or view its latest
            investigation from the incident details.
          </p>
        </div>
      </section>
    );
  }

  if (loading && !investigation) {
    return (
      <section className="feature-page">
        <div className="panel investigation-empty">
          <RefreshCw size={28} className="spin-icon" />
          <h3>Loading investigation...</h3>
          <p>Retrieving the investigation report from SentinelAI.</p>
        </div>
      </section>
    );
  }

  if (error && !investigation) {
    return (
      <section className="feature-page">
        <div className="feature-page-header">
          <h2>Investigation #{investigationId}</h2>
        </div>

        <div className="notice error-notice">{error}</div>

        <button
          className="secondary-button"
          onClick={loadInvestigation}
        >
          <RefreshCw size={16} /> Try again
        </button>
      </section>
    );
  }

  if (!investigation) return null;

  const risk = investigation.risk || {};
  const report = investigation.report || {};
  const activity = investigation.activity || [];
  const actions = report.recommended_actions || [];
  const sources = report.sources || [];
  const techniques = report.techniques || [];
const breakdown = Array.isArray(risk.breakdown)
  ? risk.breakdown
  : Object.entries(risk.breakdown || {}).map(([factor, points]) => ({
      factor,
      points,
      reason: "",
    }));

  const riskScore =
    risk.score ??
    risk.risk_score ??
    risk.total ??
    null;

  const riskLevel =
    risk.level ||
    risk.risk_level ||
    "Not assessed";

  const canReview =
    userRole === "admin" || userRole === "analyst";

  const reviewPending =
    investigation.review_status === "pending";

  return (
    <section className="feature-page investigation-page">
      <div className="feature-page-header">
        <div>
          <p className="eyebrow">INVESTIGATION CENTER</p>
          <h2>Investigation #{investigation.id}</h2>
          <p className="feature-description">
            Incident #{investigation.incident_id} ·
            Started {formatDate(investigation.started_at)}
          </p>
        </div>

        <button
          className="secondary-button"
          onClick={loadInvestigation}
          disabled={loading}
        >
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="notice error-notice">{error}</div>
      )}

      {success && (
        <div className="notice success-notice">{success}</div>
      )}

      <div className="investigation-status-grid">
        <div className="panel investigation-stat">
          <span>Investigation status</span>
          <strong>{investigation.status}</strong>
        </div>

        <div className="panel investigation-stat">
          <span>Review status</span>
          <strong>{investigation.review_status}</strong>
        </div>

        <div className="panel investigation-stat">
          <span>Risk score</span>
          <strong>
            {riskScore !== null ? `${riskScore}/100` : "—"}
          </strong>
        </div>

        <div className="panel investigation-stat">
          <span>Risk level</span>
          <strong className={`risk-label ${riskClass(riskLevel)}`}>
            {riskLevel}
          </strong>
        </div>
      </div>

      <section className="panel investigation-panel">
        <div className="investigation-panel-heading">
          <div>
            <p className="eyebrow">RISK ASSESSMENT</p>
            <h3>Risk breakdown</h3>
          </div>
          <AlertTriangle size={22} />
        </div>

        {breakdown.length > 0 ? (
  <div className="risk-table-wrapper">
    <table className="investigation-table">
      <thead>
        <tr>
          <th>Risk factor</th>
          <th>Points</th>
          <th>Explanation</th>
        </tr>
      </thead>
      <tbody>
        {breakdown.map((item, index) => (
          <tr key={index}>
            <td>{displayValue(item.factor)}</td>
            <td className="risk-points">
              {displayValue(item.points)}
            </td>
            <td>{displayValue(item.reason)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  </div>
) : (
  <p className="investigation-muted">
    No detailed risk breakdown was returned.
  </p>
)}
      </section>

      <section className="panel investigation-panel">
        <div className="investigation-panel-heading">
          <div>
            <p className="eyebrow">AI INVESTIGATION REPORT</p>
            <h3>{report.title || "Investigation report"}</h3>
          </div>
          <FileText size={22} />
        </div>

       <div className="investigation-report-section">
  <h4>Executive summary</h4>
  <p>
    {displayValue(
      report.executive_summary ||
      report.summary ||
      report.assessment
    )}
  </p>
</div>

        {techniques.length > 0 && (
          <div className="investigation-report-section">
            <h4>Identified techniques</h4>
            <ul>
              {techniques.map((technique, index) => (
                <li key={index}>
                  {typeof technique === "string"
                    ? technique
                    : technique.name ||
                      technique.technique_id ||
                      JSON.stringify(technique)}
                </li>
              ))}
            </ul>
          </div>
        )}

        {report.grounded !== undefined && (
          <p className="investigation-grounding">
            {report.grounded
              ? "Report has at least one matched retrieval citation."
              : "Report does not have sufficient matched source grounding."}
          </p>
        )}

        <p className="investigation-muted">
          Generated by: {displayValue(report.generated_by || investigation.model)}
        </p>
      </section>

      <section className="panel investigation-panel">
        <div className="investigation-panel-heading">
          <div>
            <p className="eyebrow">RESPONSE PLAN</p>
            <h3>Recommended actions</h3>
          </div>
          <ShieldCheck size={22} />
        </div>

        {actions.length > 0 ? (
          <div className="investigation-actions">
            {actions.map((action, index) => {
              const item =
                typeof action === "string"
                  ? { action }
                  : action;

              return (
                <div className="investigation-action" key={index}>
                  <div>
                    <strong>
                      {item.action ||
                        item.title ||
                        item.description ||
                        "Recommended action"}
                    </strong>

                    {item.priority && (
                      <span>Priority: {item.priority}</span>
                    )}
                  </div>

                  {item.requires_approval && (
                    <span className="approval-required">
                      Approval required
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        ) : (
          <p className="investigation-muted">
            No recommended actions were returned.
          </p>
        )}
      </section>

      <section className="panel investigation-panel">
        <div className="investigation-panel-heading">
          <div>
            <p className="eyebrow">THREAT INTELLIGENCE</p>
            <h3>Knowledge sources</h3>
          </div>
          <FileText size={22} />
        </div>

        {sources.length > 0 ? (
          <div className="investigation-sources">
            {sources.map((source, index) => (
              <details
                className="analysis-source"
                key={source.id || index}
              >
                <summary>
                  {source.title ||
                    source.technique_id ||
                    source.cve_id ||
                    source.ref ||
                    source.id ||
                    `Source ${index + 1}`}
                </summary>

                <p>
                  <strong>Source ID:</strong>{" "}
                  {source.id || `S${index + 1}`}
                </p>

                {source.origin && (
                  <p>
                    <strong>Origin:</strong> {source.origin}
                  </p>
                )}

                {source.ref && (
                  <p>
                    <strong>Reference:</strong> {source.ref}
                  </p>
                )}

                <p>
                  {source.snippet ||
                    source.text ||
                    source.content ||
                    source.description ||
                    "No source content was provided."}
                </p>
              </details>
            ))}
          </div>
        ) : (
          <p className="investigation-muted">
            No knowledge sources were returned.
          </p>
        )}
      </section>

      {report.limitations && (
        <section className="panel investigation-panel">
          <h3>Investigation limitations</h3>
          <p>{report.limitations}</p>
        </section>
      )}

      <section className="panel investigation-panel">
        <div className="investigation-panel-heading">
          <div>
            <p className="eyebrow">LANGGRAPH EXECUTION</p>
            <h3>Agent activity</h3>
          </div>
          <Activity size={22} />
        </div>

        {activity.length > 0 ? (
          <div className="agent-activity-list">
            {activity.map((item, index) => (
              <div className="agent-activity-item" key={item.id || index}>
                <div className="agent-activity-icon">
                  <CheckCircle2 size={18} />
                </div>

                <div className="agent-activity-content">
                  <strong>{item.agent}</strong>
                  <span>
                    Status: {item.status} ·
                    {item.duration_ms != null
                      ? ` ${item.duration_ms} ms`
                      : " Duration unavailable"}
                  </span>

                  {item.output && (
  <pre className="agent-output">
    {displayValue(item.output)}
  </pre>
)}

                  <small>{formatDate(item.time)}</small>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="investigation-muted">
            No agent activity records are available.
          </p>
        )}
      </section>

      <section className="panel investigation-panel review-panel">
        <div className="investigation-panel-heading">
          <div>
            <p className="eyebrow">HUMAN OVERSIGHT</p>
            <h3>Analyst review</h3>
          </div>
          <ShieldCheck size={22} />
        </div>

        <p>
          Review the investigation and record an approval or rejection.
          This records the decision only; it does not execute the
          recommended security actions.
        </p>

        {reviewPending && canReview ? (
          <>
            <label className="review-note-label" htmlFor="review-note">
              Review note (optional)
            </label>

            <textarea
              id="review-note"
              className="review-note-input"
              value={reviewNote}
              onChange={(event) => setReviewNote(event.target.value)}
              placeholder="Explain your decision..."
              rows={4}
            />

            <div className="review-actions">
              <button
                className="secondary-button review-reject"
                onClick={() => submitReview("rejected")}
                disabled={reviewLoading}
              >
                <XCircle size={17} />
                Reject
              </button>

              <button
                className="primary-button"
                onClick={() => submitReview("approved")}
                disabled={reviewLoading}
              >
                <CheckCircle2 size={17} />
                {reviewLoading ? "Submitting..." : "Approve"}
              </button>
            </div>
          </>
        ) : reviewPending ? (
          <p className="investigation-muted">
            Analyst or administrator permissions are required to review
            this investigation.
          </p>
        ) : (
          <p className="investigation-muted">
            Review decision: {investigation.review_status}
          </p>
        )}

        {investigation.review_note && (
          <p className="investigation-review-note">
            <strong>Recorded note:</strong>{" "}
            {investigation.review_note}
          </p>
        )}
      </section>

      <div className="investigation-timestamps">
        <span>
          <Clock size={15} /> Started: {formatDate(investigation.started_at)}
        </span>
        <span>
          Finished: {formatDate(investigation.finished_at)}
        </span>
      </div>
    </section>
  );
}
