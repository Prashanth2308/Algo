import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Activity,
  Layers,
  ChevronDown,
  ChevronUp,
  Clock,
  Sparkles,
  Info,
  CheckCircle2,
  RefreshCw,
  GitBranch,
  Repeat,
  FileText,
  AlertCircle,
} from 'lucide-react';
import {
  getIncidentSeverityBadge,
  formatLikelyCause,
  formatConfidence,
  formatDateTime,
  formatTime,
} from '../utils/formatters';

export default function IncidentCenter({
  latestIncidentData,
  incidentsList = [],
  isLoading = false,
  isStale = false,
  error = null,
  onRefresh,
}) {
  const [filter, setFilter] = useState('open'); // 'open' | 'resolved' | 'all'
  const [expandedIncidentId, setExpandedIncidentId] = useState(null);

  const activeIncident = latestIncidentData?.active_incident || null;
  const openCount = latestIncidentData?.open_incident_count ?? 0;
  const unresolvedList = latestIncidentData?.unresolved_incidents || [];

  // Filtered list
  const filteredIncidents = (incidentsList || []).filter((inc) => {
    if (filter === 'open') return inc.status === 'open';
    if (filter === 'resolved') return inc.status === 'resolved';
    return true;
  });

  const toggleExpand = (id) => {
    setExpandedIncidentId((prev) => (prev === id ? null : id));
  };

  return (
    <section className="incident-center-section">
      {/* 1. Header with Badge & Privacy Pill */}
      <div className="section-header">
        <div className="section-title-with-badge">
          <div className="incident-title-icon-wrap">
            <Layers size={22} className="incident-header-icon" />
          </div>
          <div>
            <div className="incident-title-row">
              <h2 className="section-title">Incident & Root-Cause Center</h2>
              {openCount > 0 ? (
                <span className="incident-count-badge open-badge">
                  <span className="incident-pulse-dot" />
                  {openCount} Unresolved {openCount === 1 ? 'Incident' : 'Incidents'}
                </span>
              ) : (
                <span className="incident-count-badge resolved-badge">
                  <CheckCircle2 size={14} />
                  0 Active Incidents
                </span>
              )}
            </div>
            <p className="incident-subtitle">
              Deterministic, explainable multi-signal event correlation & local root-cause attribution
            </p>
          </div>
        </div>

        <div className="header-right-tools">
          <div className="incident-privacy-pill">
            <ShieldCheck size={14} className="privacy-pill-icon" />
            <span>100% Local Heuristics • Zero LLM • Zero Cloud</span>
          </div>
          {onRefresh && (
            <button
              className="btn-refresh-incidents"
              onClick={onRefresh}
              title="Refresh Incidents"
            >
              <RefreshCw size={14} className={isLoading ? 'spin-icon' : ''} />
            </button>
          )}
        </div>
      </div>

      {/* Stale Telemetry Callout */}
      {isStale && (
        <div className="incident-stale-banner">
          <AlertCircle size={16} />
          <span>Collector agent telemetry is stalled. Incident evaluation will resume automatically when metrics resume.</span>
        </div>
      )}

      {/* Error Callout */}
      {error && (
        <div className="incident-error-banner">
          <AlertTriangle size={18} />
          <div className="error-content">
            <h4>Failed to Load Incidents</h4>
            <p>{typeof error === 'string' ? error : error.message || 'REST API Error'}</p>
          </div>
          {onRefresh && (
            <button className="btn-retry-incidents" onClick={onRefresh}>
              Retry
            </button>
          )}
        </div>
      )}

      {/* 2. Primary Active Incident Spotlight Card */}
      {activeIncident && (
        <div className={`active-incident-card ${activeIncident.severity ? `severity-${activeIncident.severity.toLowerCase()}` : ''}`}>
          <div className="active-incident-banner-header">
            <div className="banner-left">
              <div className="incident-alert-indicator">
                <ShieldAlert size={20} />
              </div>
              <div>
                <div className="banner-status-row">
                  <span className={`incident-severity-tag ${getIncidentSeverityBadge(activeIncident.severity).badgeClass}`}>
                    {activeIncident.severity?.toUpperCase()} SEVERITY
                  </span>
                  <span className={`correlation-state-tag ${activeIncident.correlation_state === 'accumulating' ? 'state-accumulating' : 'state-closed'}`}>
                    {activeIncident.correlation_state === 'accumulating' ? 'CORRELATION WINDOW ACTIVE' : 'CORRELATION CLOSED'}
                  </span>
                  {activeIncident.is_recurrent === 1 && (
                    <span className="recurrence-tag">
                      <Repeat size={12} /> Recurrent Incident {activeIncident.predecessor_id ? `(#${activeIncident.predecessor_id})` : ''}
                    </span>
                  )}
                  {activeIncident.split_from_id && (
                    <span className="split-tag">
                      <GitBranch size={12} /> Split from Incident #{activeIncident.split_from_id}
                    </span>
                  )}
                </div>
                <h3 className="active-incident-title">
                  Incident #{activeIncident.id}: {activeIncident.title || formatLikelyCause(activeIncident.likely_cause)}
                </h3>
              </div>
            </div>

            <div className="banner-right font-mono">
              <div className="incident-time-col">
                <span className="time-label"><Clock size={12} /> First Seen:</span>
                <span className="time-val">{formatTime(activeIncident.timestamp)}</span>
              </div>
              <div className="incident-time-col">
                <span className="time-label"><Activity size={12} /> Last Signal:</span>
                <span className="time-val">{formatTime(activeIncident.last_seen)}</span>
              </div>
            </div>
          </div>

          {/* Incident Attribution & Heuristics Row */}
          <div className="incident-metrics-grid">
            {/* Likely Cause & Heuristic Confidence */}
            <div className="grid-cell cause-cell">
              <span className="cell-label">Likely Operational Attribution</span>
              <h4 className="cause-title">{formatLikelyCause(activeIncident.likely_cause)}</h4>
              <div className="confidence-meter-container">
                <div className="confidence-label-row">
                  <span className="confidence-text">
                    Corroboration Confidence: <strong>{formatConfidence(activeIncident.confidence).display}</strong>
                  </span>
                  <span className="confidence-level-tag">
                    {formatConfidence(activeIncident.confidence).level}
                  </span>
                </div>
                <div className="confidence-track">
                  <div
                    className="confidence-fill"
                    style={{ width: `${formatConfidence(activeIncident.confidence).percent}%` }}
                  />
                </div>
                <span className="confidence-hint">
                  Bounded heuristic index (0.10–0.95) based on multi-signal convergence; not a probability.
                </span>
              </div>
            </div>

            {/* Lifecycle & Recovery Counter */}
            <div className="grid-cell lifecycle-cell">
              <span className="cell-label">Resolution Lifecycle</span>
              <div className="lifecycle-progress-box">
                <div className="lifecycle-counter-row">
                  <span className="recovery-count-text">
                    Clean Telemetry Cycles: <strong>{activeIncident.recovery_clean_cycles ?? 0} / 6</strong>
                  </span>
                  <span className="lifecycle-status-tag">
                    {activeIncident.status === 'resolved' ? 'RESOLVED' : 'AWAITING RECOVERY'}
                  </span>
                </div>
                <div className="recovery-track">
                  <div
                    className="recovery-fill"
                    style={{ width: `${Math.min(100, Math.round(((activeIncident.recovery_clean_cycles ?? 0) / 6) * 100))}%` }}
                  />
                </div>
                <span className="lifecycle-hint">
                  Incident requires 6 consecutive clean collection cycles without metric anomalies or alerts to verify stabilization and transition to Resolved.
                </span>
              </div>
            </div>
          </div>

          {/* Differentiating Observed Facts vs Operational Hypothesis */}
          <div className="incident-dual-fact-hypothesis">
            <div className="fact-box">
              <div className="fact-box-header">
                <Activity size={14} className="fact-icon" />
                <h5>Observed Telemetry Facts</h5>
              </div>
              <p className="fact-text">{activeIncident.summary || 'Correlated telemetry signals detected across metric streams.'}</p>
            </div>

            <div className="hypothesis-box">
              <div className="hypothesis-box-header">
                <Info size={14} className="hypothesis-icon" />
                <h5>Possible Operational Causes</h5>
                <span className="hypothesis-caution-tag">Heuristic Attribution</span>
              </div>
              <p className="hypothesis-text">
                {activeIncident.root_cause_explanation || 'Telemetry patterns corroborate this operational condition. Observed facts are distinguished from potential operational causes.'}
              </p>
            </div>
          </div>

          {/* Quick Signals and Evidence Peek */}
          <div className="incident-signals-evidence-section">
            <div className="section-sub-header">
              <div className="sub-header-left">
                <FileText size={14} />
                <span>Correlated Signals ({activeIncident.signals?.length || 0}) & Evidence ({activeIncident.evidence?.length || 0})</span>
              </div>
              <button
                className="btn-toggle-incident-details"
                onClick={() => toggleExpand(activeIncident.id)}
              >
                {expandedIncidentId === activeIncident.id ? (
                  <><span>Collapse Breakdown</span> <ChevronUp size={14} /></>
                ) : (
                  <><span>Expand Full Evidence Breakdown</span> <ChevronDown size={14} /></>
                )}
              </button>
            </div>

            {expandedIncidentId === activeIncident.id && (
              <div className="expanded-incident-breakdown">
                {/* Signals Table */}
                <div className="breakdown-table-wrapper">
                  <h6 className="breakdown-subtitle">Normalized Signal Log</h6>
                  {(!activeIncident.signals || activeIncident.signals.length === 0) ? (
                    <p className="empty-subtext">No individual signals recorded.</p>
                  ) : (
                    <table className="signals-table">
                      <thead>
                        <tr>
                          <th>Timestamp</th>
                          <th>Source</th>
                          <th>Metric</th>
                          <th>Observed Value</th>
                          <th>Threshold / Baseline</th>
                          <th>Event Identity</th>
                        </tr>
                      </thead>
                      <tbody>
                        {activeIncident.signals.map((sig, idx) => (
                          <tr key={sig.event_id || idx}>
                            <td className="font-mono">{formatTime(sig.timestamp)}</td>
                            <td><span className="signal-source-badge">{sig.source || 'metric'}</span></td>
                            <td><strong>{sig.metric_name ? sig.metric_name.toUpperCase() : 'TELEMETRY'}</strong></td>
                            <td className="font-mono">{typeof sig.value === 'number' ? sig.value.toFixed(1) : (sig.value || '—')}</td>
                            <td className="font-mono">{sig.threshold != null ? sig.threshold : (sig.baseline != null ? sig.baseline : '—')}</td>
                            <td className="font-mono event-id-cell" title={sig.event_id}>
                              {sig.event_id ? `${sig.event_id.slice(0, 10)}...` : '—'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>

                {/* Evidence Factors */}
                <div className="evidence-factors-wrapper">
                  <h6 className="breakdown-subtitle">Attribution Evidence Factors</h6>
                  {(!activeIncident.evidence || activeIncident.evidence.length === 0) ? (
                    <p className="empty-subtext">No structured evidence factors recorded.</p>
                  ) : (
                    <div className="evidence-card-list">
                      {activeIncident.evidence.map((ev, idx) => (
                        <div key={idx} className={`evidence-item ${ev.is_contradictory ? 'evidence-contradictory' : ''}`}>
                          <div className="evidence-top-row">
                            <span className="evidence-factor-name">{ev.factor}</span>
                            {ev.weight != null && (
                              <span className="evidence-weight">Weight: {ev.weight > 0 ? `+${ev.weight.toFixed(2)}` : ev.weight.toFixed(2)}</span>
                            )}
                          </div>
                          <p className="evidence-detail">{ev.detail}</p>
                          {ev.is_contradictory && (
                            <span className="evidence-warning-badge">Contradictory Signal (Penalized Confidence)</span>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* 3. Incidents History & Multi-Incident Center */}
      <div className="incident-history-container">
        <div className="history-toolbar">
          <div className="history-toolbar-left">
            <h3 className="history-section-title">Incident History & All Reports</h3>
            <span className="history-total-count font-mono">
              Showing {filteredIncidents.length} {filter !== 'all' ? filter : ''} incidents
            </span>
          </div>

          <div className="incident-filter-tabs">
            <button
              className={`filter-tab ${filter === 'open' ? 'active' : ''}`}
              onClick={() => setFilter('open')}
            >
              Open ({openCount})
            </button>
            <button
              className={`filter-tab ${filter === 'resolved' ? 'active' : ''}`}
              onClick={() => setFilter('resolved')}
            >
              Resolved ({(incidentsList || []).filter((i) => i.status === 'resolved').length})
            </button>
            <button
              className={`filter-tab ${filter === 'all' ? 'active' : ''}`}
              onClick={() => setFilter('all')}
            >
              All ({(incidentsList || []).length})
            </button>
          </div>
        </div>

        {/* Empty State */}
        {filteredIncidents.length === 0 ? (
          <div className="empty-incidents-card">
            <CheckCircle2 size={42} className="empty-incidents-icon" />
            <h4>No {filter !== 'all' ? filter : ''} Incidents Found</h4>
            <p>
              AlgoSafe local event correlation engine has recorded zero {filter !== 'all' ? filter : ''} incidents.
              Metrics and anomaly detection continue running locally with zero cloud dependencies.
            </p>
          </div>
        ) : (
          <div className="incidents-table-wrapper">
            <table className="incidents-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Status</th>
                  <th>Severity</th>
                  <th>Likely Cause / Title</th>
                  <th>Confidence</th>
                  <th>Clean Cycles</th>
                  <th>Correlation State</th>
                  <th>First Seen</th>
                  <th>Last Seen</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {filteredIncidents.map((incident) => {
                  const isCurrentExpanded = expandedIncidentId === incident.id;
                  const sev = getIncidentSeverityBadge(incident.severity);
                  const conf = formatConfidence(incident.confidence);
                  const isOpen = incident.status === 'open';

                  return (
                    <React.Fragment key={incident.id}>
                      <tr className={`incident-row ${isOpen ? 'row-open' : 'row-resolved'} ${isCurrentExpanded ? 'row-expanded' : ''}`}>
                        <td className="font-mono">#{incident.id}</td>
                        <td>
                          <span className={`status-pill ${isOpen ? 'status-open' : 'status-resolved'}`}>
                            {isOpen ? 'OPEN' : 'RESOLVED'}
                          </span>
                        </td>
                        <td>
                          <span className={`incident-severity-tag ${sev.badgeClass}`}>
                            {incident.severity?.toUpperCase()}
                          </span>
                        </td>
                        <td className="title-cell">
                          <div className="incident-title-text">
                            <strong>{incident.title || formatLikelyCause(incident.likely_cause)}</strong>
                            {incident.is_recurrent === 1 && (
                              <span className="badge-recurrent" title={`Recurrent incident (predecessor #${incident.predecessor_id})`}>
                                Recurrent
                              </span>
                            )}
                            {incident.split_from_id && (
                              <span className="badge-split" title={`Split from incident #${incident.split_from_id}`}>
                                Split
                              </span>
                            )}
                          </div>
                          <span className="incident-cause-subtext">{formatLikelyCause(incident.likely_cause)}</span>
                        </td>
                        <td>
                          <div className="confidence-compact-cell">
                            <span className="conf-val font-mono">{conf.display}</span>
                            <span className="conf-lvl">{conf.level}</span>
                          </div>
                        </td>
                        <td className="font-mono">
                          <span className={`cycles-badge ${incident.recovery_clean_cycles >= 6 ? 'cycles-complete' : 'cycles-pending'}`}>
                            {incident.recovery_clean_cycles ?? 0}/6
                          </span>
                        </td>
                        <td>
                          <span className={`state-badge ${incident.correlation_state === 'accumulating' ? 'badge-accumulating' : 'badge-closed'}`}>
                            {incident.correlation_state || 'closed'}
                          </span>
                        </td>
                        <td className="font-mono text-muted">{formatDateTime(incident.timestamp)}</td>
                        <td className="font-mono text-muted">{formatDateTime(incident.last_seen)}</td>
                        <td>
                          <button
                            className="btn-view-details"
                            onClick={() => toggleExpand(incident.id)}
                            title="Toggle Incident Details"
                          >
                            {isCurrentExpanded ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
                          </button>
                        </td>
                      </tr>

                      {/* Detail Expansion Row */}
                      {isCurrentExpanded && (
                        <tr className="incident-details-row">
                          <td colSpan={10}>
                            <div className="inline-detail-drawer">
                              <div className="drawer-grid">
                                <div className="drawer-facts">
                                  <h6>Observed Telemetry Facts:</h6>
                                  <p>{incident.summary || 'Continuous metric signals observed by local monitoring agents.'}</p>
                                </div>
                                <div className="drawer-hypo">
                                  <h6>Possible Operational Causes (Hypothesis):</h6>
                                  <p>{incident.root_cause_explanation || 'Operational condition matches heuristic rules based on metric outliers and threshold breaches.'}</p>
                                </div>
                              </div>

                              {incident.resolved_at && (
                                <div className="drawer-resolved-meta font-mono">
                                  <CheckCircle2 size={13} className="text-emerald" />
                                  <span>Incident verified stabilized and resolved at: {formatDateTime(incident.resolved_at)}</span>
                                </div>
                              )}

                              {/* Signals list */}
                              {incident.signals && incident.signals.length > 0 && (
                                <div className="drawer-signals-section">
                                  <h6 className="signals-heading">Correlated Telemetry Signals ({incident.signals.length})</h6>
                                  <div className="signals-chips">
                                    {incident.signals.map((s, idx) => (
                                      <div key={s.event_id || idx} className="signal-chip">
                                        <span className="chip-time font-mono">{formatTime(s.timestamp)}</span>
                                        <span className="chip-metric">{s.metric_name?.toUpperCase() || 'METRIC'}</span>
                                        <span className="chip-val font-mono">{typeof s.value === 'number' ? s.value.toFixed(1) : s.value}</span>
                                        {s.threshold != null && <span className="chip-thresh font-mono">(&ge;{s.threshold})</span>}
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
