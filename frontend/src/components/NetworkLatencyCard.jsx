import React, { useState, useEffect } from 'react';
import { Activity, Gauge, RefreshCw, AlertCircle, ArrowUpRight, TrendingUp } from 'lucide-react';
import { getLatestLatency, getLatencyHistory, probeLatency } from '../services/api';
import { formatTime } from '../utils/formatters';

export default function NetworkLatencyCard() {
  const [latestLatency, setLatestLatency] = useState(null);
  const [history, setHistory] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [isProbing, setIsProbing] = useState(false);

  const fetchData = async () => {
    setIsLoading(true);
    try {
      const [latestRes, historyRes] = await Promise.all([
        getLatestLatency(),
        getLatencyHistory(15),
      ]);
      if (latestRes?.data) setLatestLatency(latestRes.data);
      if (historyRes?.data) setHistory(historyRes.data);
    } catch (e) {
      console.error('Failed to fetch latency', e);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, []);

  const handleSimulateProbe = async (mockMs) => {
    setIsProbing(true);
    try {
      await probeLatency(mockMs, '127.0.0.1:local_loopback');
      fetchData();
    } catch (e) {
      console.error(e);
    } finally {
      setIsProbing(false);
    }
  };

  const ms = latestLatency?.latency_ms ?? 5.0;
  const baseline = latestLatency?.baseline_ms ?? 5.0;
  const severity = latestLatency?.severity ?? 'NORMAL';
  const hypothesis = latestLatency?.operational_hypothesis ?? 'Nominal latency range.';

  const severityBadgeClass = {
    CRITICAL: 'badge-latency-critical',
    HIGH: 'badge-latency-high',
    MEDIUM: 'badge-latency-medium',
    NORMAL: 'badge-latency-normal',
  }[severity] || 'badge-latency-normal';

  return (
    <section className="network-latency-section">
      <div className="section-header">
        <div className="section-title-with-badge">
          <div className="incident-title-icon-wrap latency-icon-wrap">
            <Gauge size={22} className="incident-header-icon" />
          </div>
          <div>
            <div className="incident-title-row">
              <h2 className="section-title">Network Latency Monitoring</h2>
              <span className={`incident-count-badge ${severityBadgeClass}`}>
                {severity} ({ms.toFixed(1)} ms)
              </span>
            </div>
            <p className="incident-subtitle">
              Local socket handshake timings, baseline comparison, and operational hypothesis synthesis
            </p>
          </div>
        </div>

        <div className="header-right-tools">
          <button className="btn-refresh-sm" onClick={fetchData} title="Refresh Latency">
            <RefreshCw size={14} className={isLoading ? 'spin-icon' : ''} />
          </button>
        </div>
      </div>

      <div className="latency-grid">
        {/* Metric Overview Box */}
        <div className="privacy-card latency-metric-card">
          <h3 className="card-subtitle"><Activity size={16} /> Current Measured Telemetry</h3>
          <div className="latency-stat-box font-mono">
            <div className="latency-large-val">
              <span className="ms-number">{ms.toFixed(1)}</span>
              <span className="ms-unit">ms</span>
            </div>
            <div className="latency-comparison">
              <span className="baseline-label">Baseline: {baseline.toFixed(1)} ms</span>
              <span className={`diff-label ${ms > baseline ? 'text-amber' : 'text-green'}`}>
                {ms >= baseline ? `+${(ms - baseline).toFixed(1)} ms` : `${(ms - baseline).toFixed(1)} ms`}
              </span>
            </div>
          </div>

          <div className="probe-presets-row">
            <span className="probe-presets-label">Simulate Latency Probe:</span>
            <div className="probe-btn-group">
              <button className="btn-probe" onClick={() => handleSimulateProbe(5.2)} disabled={isProbing}>
                Nominal (5ms)
              </button>
              <button className="btn-probe btn-probe-amber" onClick={() => handleSimulateProbe(35.0)} disabled={isProbing}>
                Moderate (35ms)
              </button>
              <button className="btn-probe btn-probe-orange" onClick={() => handleSimulateProbe(68.0)} disabled={isProbing}>
                High (68ms)
              </button>
              <button className="btn-probe btn-probe-red" onClick={() => handleSimulateProbe(142.0)} disabled={isProbing}>
                Critical (142ms)
              </button>
            </div>
          </div>
        </div>

        {/* Operational Hypothesis Box */}
        <div className="privacy-card hypothesis-card">
          <h3 className="card-subtitle"><TrendingUp size={16} /> Operational Hypothesis & Inferred Impact</h3>
          <div className="hypothesis-content-box">
            <span className="hypothesis-tag">Operational Attribution</span>
            <p className="hypothesis-body-text">{hypothesis}</p>
            <span className="fact-distinction-note">
              Measured Fact: Loopback response = {ms.toFixed(1)}ms. Downstream service impact is an operational inference, not a verified external fact.
            </span>
          </div>

          <div className="latency-history-mini">
            <span className="history-mini-title font-mono">Recent Probes (Last 5):</span>
            <div className="history-dots-row font-mono">
              {history.slice(0, 5).map((h) => (
                <div key={h.id} className="history-dot-item">
                  <span className={`dot-severity dot-${h.severity?.toLowerCase()}`} />
                  <span>{h.latency_ms.toFixed(0)}ms</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
