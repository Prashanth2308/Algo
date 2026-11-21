import React, { useState, useEffect } from 'react';
import { ShieldAlert, UserX, AlertTriangle, RefreshCw, KeyRound, CheckCircle2, Shield } from 'lucide-react';
import { getSecurityEvents, getSecuritySummary, ingestAuthEvent } from '../services/api';
import { formatTime } from '../utils/formatters';

export default function SecurityEventsCenter() {
  const [events, setEvents] = useState([]);
  const [summary, setSummary] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [filterRisk, setFilterRisk] = useState('ALL');
  const [feedbackMsg, setFeedbackMsg] = useState(null);

  const fetchData = async () => {
    setIsLoading(true);
    try {
      const [eventsRes, summaryRes] = await Promise.all([
        getSecurityEvents(filterRisk === 'ALL' ? null : filterRisk, 20),
        getSecuritySummary(),
      ]);
      if (eventsRes?.data) setEvents(eventsRes.data);
      if (summaryRes?.data) setSummary(summaryRes.data);
    } catch (e) {
      console.error('Failed to fetch security events', e);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, [filterRisk]);

  const handleSimulateAttempts = async (count, status = 'FAILED') => {
    try {
      for (let i = 0; i < count; i++) {
        await ingestAuthEvent({
          username: 'demo_operator',
          ip_address: '192.168.1.150',
          status,
        });
      }
      setFeedbackMsg(`Injected ${count} synthetic ${status} authentication event(s).`);
      fetchData();
    } catch (e) {
      console.error(e);
    }
  };

  const riskLevel = summary?.active_risk_level || 'LOW';
  const riskClass = {
    CRITICAL: 'sec-risk-critical',
    HIGH: 'sec-risk-high',
    MEDIUM: 'sec-risk-medium',
    LOW: 'sec-risk-low',
  }[riskLevel] || 'sec-risk-low';

  return (
    <section className="security-events-section">
      <div className="section-header">
        <div className="section-title-with-badge">
          <div className={`incident-title-icon-wrap ${riskClass}`}>
            <UserX size={22} className="incident-header-icon" />
          </div>
          <div>
            <div className="incident-title-row">
              <h2 className="section-title">Security & Authentication Events</h2>
              <span className={`incident-count-badge ${riskClass}`}>
                CURRENT RISK: {riskLevel}
              </span>
            </div>
            <p className="incident-subtitle">
              Repeated failed login detection with HMAC-SHA256 pseudonymized identifiers and zero credential persistence
            </p>
          </div>
        </div>

        <div className="header-right-tools">
          <button className="btn-refresh-sm" onClick={fetchData} title="Refresh Security Events">
            <RefreshCw size={14} className={isLoading ? 'spin-icon' : ''} />
          </button>
        </div>
      </div>

      {feedbackMsg && (
        <div className="saas-action-alert">
          <span>{feedbackMsg}</span>
          <button className="btn-dismiss" onClick={() => setFeedbackMsg(null)}>×</button>
        </div>
      )}

      {/* Simulator Quick Action Bar */}
      <div className="sec-simulator-bar">
        <span className="sec-bar-label"><KeyRound size={15} /> Synthetic Authentication Simulator:</span>
        <div className="sec-btn-group">
          <button className="btn-sec-action" onClick={() => handleSimulateAttempts(1)}>
            +1 Single Failure (Low)
          </button>
          <button className="btn-sec-action" onClick={() => handleSimulateAttempts(3)}>
            +3 Repeated Failures (Medium)
          </button>
          <button className="btn-sec-action btn-sec-amber" onClick={() => handleSimulateAttempts(5)}>
            +5 Credential Stuffing (High)
          </button>
          <button className="btn-sec-action btn-sec-red" onClick={() => handleSimulateAttempts(10)}>
            +10 Brute-Force Assault (Critical)
          </button>
          <button className="btn-sec-action btn-sec-green" onClick={() => handleSimulateAttempts(1, 'SUCCESS')}>
            +1 Successful Login
          </button>
        </div>
      </div>

      {/* Security Events Table */}
      <div className="privacy-card sec-events-card">
        <div className="card-header-row">
          <h3 className="card-subtitle"><Shield size={16} /> Pseudonymized Security Risk Summaries</h3>
          <div className="filter-pill-group">
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((lvl) => (
              <button
                key={lvl}
                className={`filter-pill ${filterRisk === lvl ? 'active-pill' : ''}`}
                onClick={() => setFilterRisk(lvl)}
              >
                {lvl}
              </button>
            ))}
          </div>
        </div>
        <p className="hint-text">
          Pseudonymized hashes isolate user identity (<code>usr_...</code>, <code>src_...</code>). Passwords and raw IPs are never stored.
        </p>

        <div className="audit-table-wrapper">
          <table className="audit-table font-mono">
            <thead>
              <tr>
                <th>Time</th>
                <th>Account</th>
                <th>Source</th>
                <th>Status</th>
                <th>Attempts</th>
                <th>Risk Level</th>
                <th>Detection Reason & Recommended Investigation</th>
              </tr>
            </thead>
            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-table-cell">No security events recorded matching filter.</td>
                </tr>
              ) : (
                events.map((ev) => (
                  <tr key={ev.id}>
                    <td>{formatTime(ev.timestamp)}</td>
                    <td className="pseudo-cell">{ev.account_pseudonym}</td>
                    <td className="pseudo-cell">{ev.source_pseudonym}</td>
                    <td>
                      <span className={`auth-status-pill ${ev.status === 'SUCCESS' ? 'auth-ok' : 'auth-fail'}`}>
                        {ev.status}
                      </span>
                    </td>
                    <td>{ev.failure_count_in_window}</td>
                    <td>
                      <span className={`risk-badge risk-${ev.risk_level?.toLowerCase()}`}>
                        {ev.risk_level}
                      </span>
                    </td>
                    <td className="details-cell">
                      <div className="reason-text">{ev.detection_reason}</div>
                      <div className="rec-text text-amber">Investigate: {ev.recommended_investigation}</div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
