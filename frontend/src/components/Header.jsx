import React from 'react';
import { Shield, Activity, WifiOff, Clock, Radio, User, Play, LogOut, Server } from 'lucide-react';
import { getCollectorStatusBadge } from '../utils/formatters';

export default function Header({
  isConnected,
  isDegraded,
  lastUpdated,
  openAlertCount,
  collectorInfo,
  currentUser,
  onOpenLogin,
  onLogout,
  onOpenDemo,
  activeAgentsCount = 0,
}) {
  const collectorStatus = collectorInfo?.status || 'waiting';
  const collectorBadge = getCollectorStatusBadge(collectorStatus);

  return (
    <header className="dashboard-header">
      <div className="header-brand">
        <div className="brand-logo-container">
          <Shield className="brand-icon" size={28} />
          <span className="brand-pulse-dot" />
        </div>
        <div>
          <div className="brand-title-row">
            <h1 className="brand-title">AlgoSafe</h1>
            <span className="brand-badge">LIVE AIOPS</span>
          </div>
          <p className="brand-subtitle">Privacy-Preserving Hybrid Cloud & Edge Observability Platform</p>
        </div>
      </div>

      <div className="header-status-panel">
        <div className="header-pill">
          <Clock size={14} className="pill-icon" />
          <span>Sync: <strong>{lastUpdated || 'Waiting...'}</strong></span>
        </div>

        {/* 1. API Status Badge */}
        <div className={`connection-badge ${isConnected ? (isDegraded ? 'degraded' : 'connected') : 'offline'}`}>
          {isConnected ? (
            <>
              <span className="status-ping" />
              <Activity size={14} />
              <span>API ONLINE</span>
            </>
          ) : (
            <>
              <WifiOff size={14} />
              <span>API OFFLINE</span>
            </>
          )}
        </div>

        {/* 2. Active Agents Counter Pill */}
        <div className="header-agent-pill">
          <Server size={14} className="pill-icon" />
          <span><strong>{activeAgentsCount}</strong> {activeAgentsCount === 1 ? 'AGENT' : 'AGENTS'}</span>
        </div>

        {/* 3. Collector Heartbeat Badge */}
        {isConnected && (
          <div className={`collector-badge ${collectorBadge.statusClass}`}>
            <Radio size={13} />
            <span>{collectorBadge.label}</span>
          </div>
        )}

        {/* 4. Active Alerts Badge */}
        {openAlertCount > 0 && (
          <div className="header-alert-pill">
            <span className="alert-count-pulse">{openAlertCount}</span>
            <span>ALERT</span>
          </div>
        )}

        {/* 5. Judge Demonstration Quick Launcher */}
        <button className="btn-header-demo" onClick={onOpenDemo} title="Open Judge Demonstration Controller">
          <Play size={13} />
          <span>Judge Demo</span>
        </button>

        {/* 6. User Account & Role Badge */}
        {currentUser ? (
          <div className="header-user-badge">
            <span className={`user-role-tag ${currentUser.role}`}>
              {currentUser.role.toUpperCase()}
            </span>
            <span className="user-name-text">{currentUser.sub || currentUser.username}</span>
            <button className="btn-header-logout" onClick={onLogout} title="Sign Out">
              <LogOut size={13} />
            </button>
          </div>
        ) : (
          <button className="btn-header-login" onClick={onOpenLogin}>
            <User size={13} />
            <span>Sign In</span>
          </button>
        )}
      </div>
    </header>
  );
}
