import React from 'react';
import { Server, Database, Clock, Laptop, ShieldCheck } from 'lucide-react';
import { formatUptime, formatDateTime } from '../utils/formatters';

export default function StatusFooter({ metrics, health }) {
  const hostname = metrics?.hostname || 'localhost';
  const osInfo = metrics?.os_info || 'Unknown OS';
  const uptime = metrics?.uptime_seconds ? formatUptime(metrics.uptime_seconds) : '—';
  const dbStatus = health?.database || 'connected';

  return (
    <footer className="status-footer">
      <div className="footer-grid">
        <div className="footer-meta-item">
          <Server size={16} className="footer-icon text-cyan" />
          <span className="footer-label">Host Node:</span>
          <span className="footer-value font-mono">{hostname}</span>
        </div>

        <div className="footer-meta-item">
          <Laptop size={16} className="footer-icon text-indigo" />
          <span className="footer-label">Platform OS:</span>
          <span className="footer-value">{osInfo}</span>
        </div>

        <div className="footer-meta-item">
          <Clock size={16} className="footer-icon text-emerald" />
          <span className="footer-label">System Uptime:</span>
          <span className="footer-value font-mono">{uptime}</span>
        </div>

        <div className="footer-meta-item">
          <Database size={16} className="footer-icon text-purple" />
          <span className="footer-label">Local SQLite DB:</span>
          <span className="footer-badge-db font-mono">{dbStatus.toUpperCase()}</span>
        </div>

        <div className="footer-meta-item">
          <ShieldCheck size={16} className="footer-icon text-cyan" />
          <span className="footer-label">Collector Heartbeat:</span>
          <span className="footer-value font-mono">
            {health?.collector?.status === 'online'
              ? `ACTIVE (${health?.collector?.seconds_since_last_seen ?? 0}s ago)`
              : (health?.collector?.status?.toUpperCase() || 'WAITING')}
          </span>
        </div>
      </div>

      <div className="footer-bottom-bar">
        <div className="footer-privacy-badge">
          <ShieldCheck size={14} />
          <span>AlgoSafe Privacy Shield: All telemetry stored locally on this machine. No data leaves localhost.</span>
        </div>
        <div className="footer-version">AlgoSafe v1.0.0 (Phase 2B)</div>
      </div>
    </footer>
  );
}
