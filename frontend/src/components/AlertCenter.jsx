import React, { useState } from 'react';
import { AlertTriangle, CheckCircle2, Bell, BellOff, Filter } from 'lucide-react';
import { formatDateTime } from '../utils/formatters';

export default function AlertCenter({ alerts, openAlerts }) {
  const [filter, setFilter] = useState('all'); // 'all' | 'open' | 'resolved'

  // Filter alerts according to active tab
  const filteredAlerts = (alerts || []).filter((item) => {
    if (filter === 'open') return item.resolved === 0;
    if (filter === 'resolved') return item.resolved === 1;
    return true;
  });

  const activeCount = (openAlerts || []).length;

  return (
    <section className="alert-center-section">
      <div className="section-header">
        <div className="section-title-with-badge">
          <h2 className="section-title">Alert Center</h2>
          {activeCount > 0 ? (
            <span className="active-alerts-badge">
              <span className="alert-pulse-circle" />
              {activeCount} Active {activeCount === 1 ? 'Alert' : 'Alerts'}
            </span>
          ) : (
            <span className="no-alerts-badge">
              <CheckCircle2 size={14} />
              All Systems Normal
            </span>
          )}
        </div>

        <div className="alert-filter-tabs">
          <button
            className={`filter-tab ${filter === 'all' ? 'active' : ''}`}
            onClick={() => setFilter('all')}
          >
            All ({(alerts || []).length})
          </button>
          <button
            className={`filter-tab ${filter === 'open' ? 'active' : ''}`}
            onClick={() => setFilter('open')}
          >
            Active ({activeCount})
          </button>
          <button
            className={`filter-tab ${filter === 'resolved' ? 'active' : ''}`}
            onClick={() => setFilter('resolved')}
          >
            Resolved ({(alerts || []).filter((a) => a.resolved === 1).length})
          </button>
        </div>
      </div>

      {/* Active Alerts High-Visibility Banner */}
      {activeCount > 0 && (
        <div className="active-alert-callout">
          <div className="callout-header">
            <AlertTriangle className="callout-icon" size={20} />
            <h4 className="callout-title">Critical System Threshold Breached</h4>
          </div>
          <div className="callout-list">
            {openAlerts.map((alert) => (
              <div key={alert.id} className="callout-item">
                <span className="callout-metric">{alert.metric_name.toUpperCase()}</span>
                <span className="callout-msg">{alert.message}</span>
                <span className="callout-timestamp">{formatDateTime(alert.timestamp)}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Alert History Table */}
      <div className="alert-table-card">
        {filteredAlerts.length === 0 ? (
          <div className="empty-alerts-state">
            <BellOff size={36} className="empty-alerts-icon" />
            <h4>No {filter !== 'all' ? filter : ''} alerts found</h4>
            <p>AlgoSafe local monitoring agent has recorded zero alerts in this view.</p>
          </div>
        ) : (
          <div className="table-responsive">
            <table className="alerts-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Metric</th>
                  <th>Triggered Value</th>
                  <th>Threshold</th>
                  <th>Alert Description</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {filteredAlerts.map((alert) => {
                  const isOpen = alert.resolved === 0;
                  return (
                    <tr key={alert.id} className={isOpen ? 'row-alert-open' : 'row-alert-resolved'}>
                      <td>
                        <span className={`status-pill ${isOpen ? 'pill-open' : 'pill-resolved'}`}>
                          {isOpen ? (
                            <>
                              <AlertTriangle size={12} />
                              ACTIVE
                            </>
                          ) : (
                            <>
                              <CheckCircle2 size={12} />
                              RESOLVED
                            </>
                          )}
                        </span>
                      </td>
                      <td>
                        <span className="metric-tag">{alert.metric_name.toUpperCase()}</span>
                      </td>
                      <td className="number-cell font-mono">
                        <span className={isOpen ? 'text-critical' : 'text-muted'}>
                          {alert.value.toFixed(1)}%
                        </span>
                      </td>
                      <td className="number-cell font-mono text-muted">
                        {alert.threshold.toFixed(0)}%
                      </td>
                      <td className="message-cell">{alert.message}</td>
                      <td className="timestamp-cell font-mono">
                        {formatDateTime(alert.timestamp)}
                      </td>
                    </tr>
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
