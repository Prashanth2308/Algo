/**
 * AlgoSafe — utils/formatters.js
 * Utility formatting functions and metric threshold evaluation.
 *
 * Threshold Specifications:
 *   - CPU:  Warning >= 70%, Critical > 85%
 *   - RAM:  Warning >= 70%, Critical > 85%
 *   - Disk: Warning >= 80%, Critical > 90%
 */

export const THRESHOLDS = {
  cpu: { warning: 70.0, critical: 85.0 },
  ram: { warning: 70.0, critical: 85.0 },
  disk: { warning: 80.0, critical: 90.0 },
};

/**
 * Determine severity level for a metric based on exact thresholds.
 * @param {'cpu'|'ram'|'disk'} metricType 
 * @param {number} value 
 * @returns {'healthy'|'warning'|'critical'}
 */
export function getMetricStatus(metricType, value) {
  if (value === null || value === undefined) return 'healthy';
  const config = THRESHOLDS[metricType];
  if (!config) return 'healthy';

  if (value > config.critical) return 'critical';
  if (value >= config.warning) return 'warning';
  return 'healthy';
}

/**
 * Get human-readable status badge info (label and color classes).
 */
export function getStatusBadge(status) {
  switch (status) {
    case 'critical':
      return { label: 'CRITICAL', color: '#ef4444', bg: 'rgba(239, 68, 68, 0.15)', border: 'rgba(239, 68, 68, 0.4)' };
    case 'warning':
      return { label: 'WARNING', color: '#f59e0b', bg: 'rgba(245, 158, 11, 0.15)', border: 'rgba(245, 158, 11, 0.4)' };
    default:
      return { label: 'NORMAL', color: '#10b981', bg: 'rgba(16, 185, 129, 0.15)', border: 'rgba(16, 185, 129, 0.4)' };
  }
}

/**
 * Get badge styling for collector heartbeat status.
 * @param {'online'|'stale'|'waiting'} status
 */
export function getCollectorStatusBadge(status) {
  switch (status) {
    case 'online':
      return { label: 'COLLECTOR ACTIVE', statusClass: 'collector-active', color: '#10b981' };
    case 'stale':
      return { label: 'COLLECTOR STALLED', statusClass: 'collector-stale', color: '#f59e0b' };
    default:
      return { label: 'COLLECTOR WAITING', statusClass: 'collector-waiting', color: '#9ca3af' };
  }
}

/**
 * Format bytes per second into human-friendly transfer rate string.
 * @param {number} bytesPerSec 
 * @returns {string} e.g. "145.2 KB/s", "1.4 MB/s"
 */
export function formatByteRate(bytesPerSec) {
  if (bytesPerSec === null || bytesPerSec === undefined || isNaN(bytesPerSec)) {
    return '0.0 B/s';
  }
  const units = ['B/s', 'KB/s', 'MB/s', 'GB/s'];
  let val = Math.max(0, bytesPerSec);
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(1)} ${units[idx]}`;
}

/**
 * Format total bytes (cumulative counters).
 */
export function formatBytes(bytes) {
  if (!bytes || isNaN(bytes)) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val.toFixed(1)} ${units[idx]}`;
}

/**
 * Format uptime seconds into human-readable duration string.
 * e.g. "2d 4h 12m" or "45m 10s"
 */
export function formatUptime(seconds) {
  if (!seconds || isNaN(seconds)) return '0s';
  const totalSecs = Math.floor(seconds);
  const days = Math.floor(totalSecs / 86400);
  const hours = Math.floor((totalSecs % 86400) / 3600);
  const minutes = Math.floor((totalSecs % 3600) / 60);
  const secs = totalSecs % 60;

  const parts = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0 || days > 0) parts.push(`${hours}h`);
  if (minutes > 0 || hours > 0 || days > 0) parts.push(`${minutes}m`);
  parts.push(`${secs}s`);
  return parts.join(' ');
}

/**
 * Format timestamp into concise local time for charts and displays.
 */
export function formatTime(isoString) {
  if (!isoString) return '';
  try {
    const d = new Date(isoString);
    return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return isoString;
  }
}

/**
 * Format full date and time.
 */
export function formatDateTime(isoString) {
  if (!isoString) return '—';
  try {
    const d = new Date(isoString);
    return d.toLocaleString([], {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    });
  } catch {
    return isoString;
  }
}

/**
 * Get styling badge for incident severity: LOW, MEDIUM, HIGH, CRITICAL.
 */
export function getIncidentSeverityBadge(severity) {
  const norm = (severity || 'low').toLowerCase();
  switch (norm) {
    case 'critical':
      return {
        label: 'CRITICAL',
        color: '#ef4444',
        bg: 'rgba(239, 68, 68, 0.15)',
        border: 'rgba(239, 68, 68, 0.4)',
        badgeClass: 'incident-badge-critical',
      };
    case 'high':
      return {
        label: 'HIGH',
        color: '#f97316',
        bg: 'rgba(249, 115, 22, 0.15)',
        border: 'rgba(249, 115, 22, 0.4)',
        badgeClass: 'incident-badge-high',
      };
    case 'medium':
      return {
        label: 'MEDIUM',
        color: '#f59e0b',
        bg: 'rgba(245, 158, 11, 0.15)',
        border: 'rgba(245, 158, 11, 0.4)',
        badgeClass: 'incident-badge-medium',
      };
    case 'low':
    default:
      return {
        label: 'LOW',
        color: '#38bdf8',
        bg: 'rgba(56, 189, 248, 0.15)',
        border: 'rgba(56, 189, 248, 0.4)',
        badgeClass: 'incident-badge-low',
      };
  }
}

/**
 * Friendly label for deterministic likely cause codes.
 */
export function formatLikelyCause(cause) {
  if (!cause) return 'Unclassified Telemetry Event';
  const MAP = {
    OUTBOUND_TRAFFIC_SPIKE: 'Outbound Network Traffic Spike',
    CPU_SATURATION_COMPUTE: 'Sustained CPU Compute Saturation',
    SUSTAINED_RAM_GROWTH: 'Sustained Memory Growth Pattern',
    HIGH_DISK_CONSUMPTION: 'High Disk Storage Utilization',
    INBOUND_TRAFFIC_FLOOD: 'Inbound Network Traffic Surge',
    MULTI_METRIC_SATURATION: 'Multi-Metric System Saturation',
    TRANSIENT_METRIC_SPIKE: 'Transient Isolated Metric Spike',
    UNCORRELATED_ANOMALY: 'Uncorrelated Telemetry Anomaly',
  };
  return MAP[cause] || cause.replace(/_/g, ' ');
}

/**
 * Format heuristic confidence score into percentage and confidence level.
 */
export function formatConfidence(score) {
  if (score === null || score === undefined || isNaN(score)) {
    return { percent: 0, display: '0%', level: 'Uncertain' };
  }
  const clamped = Math.min(0.95, Math.max(0.1, Number(score)));
  const percent = Math.round(clamped * 100);
  let level = 'Low Heuristic';
  if (percent >= 75) level = 'Strong Corroboration';
  else if (percent >= 50) level = 'Moderate Corroboration';

  return {
    percent,
    display: `${percent}%`,
    level,
  };
}
