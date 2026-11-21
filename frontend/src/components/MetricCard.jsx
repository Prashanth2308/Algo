import React from 'react';
import { getMetricStatus, getStatusBadge } from '../utils/formatters';

export default function MetricCard({
  title,
  value,
  unit = '%',
  metricType,
  thresholdWarning,
  thresholdCritical,
  icon: Icon,
  subtitle,
  secondaryStats,
  accentColor,
}) {
  const numericVal = typeof value === 'number' ? value : 0;
  const status = metricType ? getMetricStatus(metricType, numericVal) : 'healthy';
  const badge = getStatusBadge(status);

  // Compute progress percentage capped at 100
  const progressPercent = Math.min(Math.max(numericVal, 0), 100);

  // Status color mapping for progress bar
  const barColor = status === 'critical' ? '#ef4444' : status === 'warning' ? '#f59e0b' : (accentColor || '#10b981');

  return (
    <div className={`metric-card ${status !== 'healthy' ? `border-${status}` : ''}`}>
      <div className="metric-card-header">
        <div className="metric-title-group">
          <div className="metric-icon-badge" style={{ color: barColor, backgroundColor: `${barColor}18` }}>
            {Icon && <Icon size={18} />}
          </div>
          <span className="metric-title">{title}</span>
        </div>
        {metricType && (
          <span
            className="metric-status-badge"
            style={{ color: badge.color, backgroundColor: badge.bg, borderColor: badge.border }}
          >
            {badge.label}
          </span>
        )}
      </div>

      <div className="metric-value-container">
        <span className="metric-main-value">
          {typeof value === 'number' ? value.toFixed(1) : (value ?? '—')}
        </span>
        <span className="metric-unit">{unit}</span>
      </div>

      {metricType && (
        <div className="metric-progress-wrapper">
          <div className="metric-progress-track">
            <div
              className="metric-progress-fill"
              style={{
                width: `${progressPercent}%`,
                backgroundColor: barColor,
                boxShadow: status !== 'healthy' ? `0 0 10px ${barColor}` : 'none',
              }}
            />
            {/* Threshold marker indicators */}
            {thresholdWarning && (
              <span
                className="threshold-marker warning-marker"
                style={{ left: `${thresholdWarning}%` }}
                title={`Warning: ${thresholdWarning}%`}
              />
            )}
            {thresholdCritical && (
              <span
                className="threshold-marker critical-marker"
                style={{ left: `${thresholdCritical}%` }}
                title={`Critical: ${thresholdCritical}%`}
              />
            )}
          </div>
          <div className="metric-threshold-labels">
            <span>0%</span>
            <span>
              Warn: <strong>{thresholdWarning}%</strong> • Crit: <strong>{thresholdCritical}%</strong>
            </span>
            <span>100%</span>
          </div>
        </div>
      )}

      {subtitle && <div className="metric-subtitle">{subtitle}</div>}

      {secondaryStats && (
        <div className="metric-secondary-stats">
          {secondaryStats.map((stat, i) => (
            <div key={i} className="secondary-stat-item">
              <span className="secondary-stat-label">{stat.label}</span>
              <span className="secondary-stat-value">{stat.value}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
