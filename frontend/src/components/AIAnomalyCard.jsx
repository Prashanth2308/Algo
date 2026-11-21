import React from 'react';
import { Brain, ShieldCheck, AlertTriangle, TrendingUp, Clock, Sparkles } from 'lucide-react';
import { formatTime } from '../utils/formatters';

export default function AIAnomalyCard({ anomalyData }) {
  if (!anomalyData) return null;

  const {
    status = 'WARMING_UP',
    samples_collected = 0,
    samples_required = 100,
    has_active_anomaly = false,
    active_anomaly = null,
    latest_anomaly = null,
  } = anomalyData;

  const isWarmingUp = status === 'WARMING_UP';
  const progressPercent = Math.min(100, Math.round((samples_collected / Math.max(1, samples_required)) * 100));

  // Determine severity styling
  const severity = active_anomaly?.severity?.toLowerCase() || 'normal';
  const severityBadgeClass = {
    critical: 'anomaly-badge-critical',
    high: 'anomaly-badge-high',
    medium: 'anomaly-badge-medium',
    low: 'anomaly-badge-low',
  }[severity] || 'anomaly-badge-normal';

  return (
    <div className={`ai-anomaly-card ${has_active_anomaly ? `anomaly-card-${severity}` : ''}`}>
      {/* Header */}
      <div className="anomaly-card-header">
        <div className="anomaly-header-left">
          <div className={`anomaly-icon-box ${has_active_anomaly ? 'anomaly-icon-alert' : ''}`}>
            <Brain size={22} />
          </div>
          <div>
            <div className="anomaly-title-row">
              <h3 className="anomaly-title">Local AI Anomaly Detection</h3>
              <span className={`anomaly-status-badge ${isWarmingUp ? 'status-warming' : 'status-active'}`}>
                {isWarmingUp ? `WARMING UP (${samples_collected}/${samples_required})` : 'BASELINE ACTIVE'}
              </span>
            </div>
            <p className="anomaly-subtitle">
              Continuous multi-metric behavior modeling via scikit-learn Isolation Forest
            </p>
          </div>
        </div>

        <div className="anomaly-privacy-pill">
          <ShieldCheck size={14} className="privacy-pill-icon" />
          <span>Zero Cloud • 100% Local Inference • Zero LLM</span>
        </div>
      </div>

      {/* Body */}
      <div className="anomaly-card-body">
        {isWarmingUp ? (
          <div className="anomaly-warming-container">
            <div className="anomaly-warming-meta">
              <span className="warming-label">Baseline Calibration Progress</span>
              <span className="warming-count">{samples_collected} / {samples_required} clean samples ({progressPercent}%)</span>
            </div>
            <div className="anomaly-progress-track">
              <div
                className="anomaly-progress-fill"
                style={{ width: `${progressPercent}%` }}
              />
            </div>
            <p className="anomaly-warming-note">
              Learning normal desktop and server behavior. Fixed CPU/RAM/Disk alerts remain fully active.
            </p>
          </div>
        ) : has_active_anomaly && active_anomaly ? (
          <div className="anomaly-active-container">
            <div className="anomaly-active-header">
              <div className="anomaly-severity-display">
                <span className={`anomaly-severity-badge ${severityBadgeClass}`}>
                  {active_anomaly.severity?.toUpperCase()} ANOMALY
                </span>
                <div className="anomaly-score-box">
                  <span className="anomaly-score-label">Anomaly Index</span>
                  <span className="anomaly-score-value font-mono">
                    {(active_anomaly.anomaly_score ?? 0).toFixed(2)}
                    <span className="anomaly-score-max"> / 1.00</span>
                  </span>
                </div>
              </div>

              <div className="anomaly-timestamps font-mono">
                <div className="anomaly-time-row">
                  <Clock size={13} />
                  <span>First: {formatTime(active_anomaly.timestamp)}</span>
                </div>
                <div className="anomaly-time-row">
                  <TrendingUp size={13} />
                  <span>Last: {formatTime(active_anomaly.last_seen)}</span>
                </div>
              </div>
            </div>

            {/* Explanation */}
            <div className="anomaly-explanation-box">
              <AlertTriangle size={18} className="anomaly-explanation-icon" />
              <div className="anomaly-explanation-content">
                <span className="fact-label">Observed Telemetry Fact:</span>
                <p className="anomaly-explanation-text">{active_anomaly.explanation}</p>
              </div>
            </div>

            {/* Top Contributors: Baseline vs Current */}
            {Array.isArray(active_anomaly.top_contributors) && active_anomaly.top_contributors.length > 0 && (
              <div className="anomaly-contributors-section">
                <span className="contributors-label">Contributing Divergences (Baseline vs Observed):</span>
                <div className="contributors-grid">
                  {active_anomaly.top_contributors.map((c, i) => (
                    <div key={i} className="contributor-card font-mono">
                      <span className="contributor-name">{c.label || c.feature || c.metric_name}</span>
                      <div className="contributor-values">
                        <span>Observed: <strong>{c.raw_value !== undefined ? c.raw_value : `${(c.z_score ?? 0).toFixed(1)}σ`}</strong></span>
                        <span className="contributor-sigma">Deviation: +{(c.deviation_sigma || c.z_score || 0).toFixed(1)}σ</span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Investigation Recommendations & Cautious Causality */}
            <div className="anomaly-investigation-box">
              <div className="investigation-header">
                <Sparkles size={14} className="investigation-icon" />
                <h5>Recommended Investigation & Possible Operational Causes</h5>
                <span className="non-prob-tag">Heuristic Attribution</span>
              </div>
              <ul className="investigation-steps">
                <li>• Inspect top CPU/RAM consuming tasks via OS task manager or top CLI.</li>
                <li>• Correlate socket connection activity if network upload/download deviation is elevated.</li>
                <li>• Verify if recent software build, container launch, or batch processing job caused transient deviation.</li>
              </ul>
              <span className="investigation-note">
                Heuristic Anomaly Index is a calibrated continuous score; not a statistical probability of hardware failure.
              </span>
            </div>
          </div>
        ) : (
          <div className="anomaly-normal-container">
            <div className="anomaly-normal-icon-row">
              <div className="anomaly-pulse-ring">
                <Sparkles size={18} className="anomaly-normal-icon" />
              </div>
              <div className="anomaly-normal-text">
                <h4 className="anomaly-normal-title">Baseline Normal</h4>
                <p className="anomaly-normal-desc">
                  Telemetry telemetry patterns across CPU, RAM, Disk, and Network are within clean historical bounds.
                  Continuous sliding window retrains periodically to capture steady-state shifts without contamination.
                </p>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
