import React, { useState, useEffect } from 'react';
import { Wifi, WifiOff, RefreshCw, Send, Layers, CheckCircle2, AlertTriangle, ArrowRight } from 'lucide-react';
import { getSaaSStatus, toggleSaaSReceiver, enqueueSaaSDemo, flushSaaSOutbox } from '../services/api';
import { formatTime } from '../utils/formatters';

export default function SaaSConnectivityCard() {
  const [statusData, setStatusData] = useState(null);
  const [isLoading, setIsLoading] = useState(false);
  const [actionMsg, setActionMsg] = useState(null);

  const fetchStatus = async () => {
    setIsLoading(true);
    try {
      const res = await getSaaSStatus();
      if (res?.data) {
        setStatusData(res.data);
      }
    } catch (e) {
      console.error('Failed to fetch SaaS status', e);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchStatus();
  }, []);

  const handleToggle = async (targetOnline) => {
    try {
      await toggleSaaSReceiver(targetOnline);
      setActionMsg(`Mock SaaS Receiver turned ${targetOnline ? 'ONLINE' : 'OFFLINE'}.`);
      fetchStatus();
    } catch (e) {
      console.error(e);
    }
  };

  const handleEnqueue = async () => {
    try {
      await enqueueSaaSDemo({
        metric: 'cpu_and_network_summary',
        cpu_percent: Math.round(30 + Math.random() * 20),
        ram_percent: 55.0,
        sanitized: true,
      });
      setActionMsg('Sanitized permitted metadata event enqueued to local SQLite outbox.');
      fetchStatus();
    } catch (e) {
      console.error(e);
    }
  };

  const handleFlush = async () => {
    try {
      const res = await flushSaaSOutbox();
      const attempted = res?.data?.attempted ?? 0;
      const delivered = res?.data?.delivered ?? 0;
      const retrying = res?.data?.retrying ?? 0;
      setActionMsg(`Outbox flush complete: ${delivered} delivered, ${retrying} retrying.`);
      fetchStatus();
    } catch (e) {
      console.error(e);
    }
  };

  const isOnline = statusData?.receiver_online ?? true;
  const queueDepth = statusData?.queue_depth ?? 0;
  const deliveries = statusData?.recent_deliveries || [];

  return (
    <section className="saas-connectivity-section">
      <div className="section-header">
        <div className="section-title-with-badge">
          <div className={`incident-title-icon-wrap ${isOnline ? 'saas-icon-online' : 'saas-icon-offline'}`}>
            {isOnline ? <Wifi size={22} className="incident-header-icon" /> : <WifiOff size={22} className="incident-header-icon" />}
          </div>
          <div>
            <div className="incident-title-row">
              <h2 className="section-title">SaaS Connectivity & Persistent Outbox</h2>
              <span className={`incident-count-badge ${isOnline ? 'saas-badge-online' : 'saas-badge-offline'}`}>
                {isOnline ? 'RECEIVER ONLINE' : 'RECEIVER OFFLINE (OUTAGE)'}
              </span>
            </div>
            <p className="incident-subtitle">
              Local mock receiver with persistent SQLite outbox buffering, exponential backoff, and idempotent delivery
            </p>
          </div>
        </div>

        <div className="header-right-tools">
          <button className="btn-refresh-sm" onClick={fetchStatus} title="Refresh Outbox Status">
            <RefreshCw size={14} className={isLoading ? 'spin-icon' : ''} />
          </button>
        </div>
      </div>

      {actionMsg && (
        <div className="saas-action-alert">
          <span>{actionMsg}</span>
          <button className="btn-dismiss" onClick={() => setActionMsg(null)}>×</button>
        </div>
      )}

      <div className="saas-grid">
        {/* Outbox Queue Metrics */}
        <div className="saas-card queue-depth-card">
          <h3 className="card-subtitle"><Layers size={16} /> Outbox Queue Depth & Status</h3>

          <div className="saas-stats-row font-mono">
            <div className="saas-stat-item">
              <span className="stat-label">Queue Depth</span>
              <span className={`stat-value ${queueDepth > 0 ? 'text-amber' : 'text-green'}`}>{queueDepth}</span>
            </div>
            <div className="saas-stat-item">
              <span className="stat-label">Pending</span>
              <span className="stat-value">{statusData?.pending ?? 0}</span>
            </div>
            <div className="saas-stat-item">
              <span className="stat-label">Retrying</span>
              <span className="stat-value text-amber">{statusData?.retrying ?? 0}</span>
            </div>
            <div className="saas-stat-item">
              <span className="stat-label">Delivered</span>
              <span className="stat-value text-green">{statusData?.delivered ?? 0}</span>
            </div>
          </div>

          <div className="simulator-controls">
            <span className="controls-label">Outage Simulator Controls:</span>
            <div className="btn-group-saas">
              <button
                className={`btn-saas-toggle ${isOnline ? 'active-online' : ''}`}
                onClick={() => handleToggle(true)}
              >
                <Wifi size={14} /> Set Online
              </button>
              <button
                className={`btn-saas-toggle ${!isOnline ? 'active-offline' : ''}`}
                onClick={() => handleToggle(false)}
              >
                <WifiOff size={14} /> Simulate Outage
              </button>
              <button className="btn-saas-action" onClick={handleEnqueue}>
                <Send size={14} /> Enqueue Metadata
              </button>
              <button className="btn-saas-action btn-flush" onClick={handleFlush}>
                <RefreshCw size={14} /> Flush Outbox
              </button>
            </div>
          </div>
        </div>

        {/* Recent Deliveries Table */}
        <div className="saas-card deliveries-table-card">
          <h3 className="card-subtitle"><CheckCircle2 size={16} /> Outbox Record Ledger</h3>
          <p className="hint-text">Persistent SQLite records. Only sanitized, permitted metadata is buffered.</p>

          <div className="audit-table-wrapper">
            <table className="audit-table font-mono">
              <thead>
                <tr>
                  <th>Event ID</th>
                  <th>Status</th>
                  <th>Retries</th>
                  <th>Delivered At / Error</th>
                </tr>
              </thead>
              <tbody>
                {deliveries.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="empty-table-cell">No outbox records yet.</td>
                  </tr>
                ) : (
                  deliveries.map((item) => (
                    <tr key={item.id}>
                      <td className="event-id-cell">{item.event_id?.slice(0, 16)}...</td>
                      <td>
                        <span className={`outbox-status-tag status-${item.status?.toLowerCase()}`}>
                          {item.status}
                        </span>
                      </td>
                      <td>{item.retry_count} / {item.max_retries}</td>
                      <td>
                        {item.status === 'DELIVERED' ? (
                          <span className="text-green">{formatTime(item.delivered_at)}</span>
                        ) : (
                          <span className="text-amber">{item.last_error || 'Awaiting scheduled retry'}</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
