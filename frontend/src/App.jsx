import React, { useState, useEffect, useRef, useCallback } from 'react';
import Header from './components/Header';
import SystemOverview from './components/SystemOverview';
import PerformanceCharts from './components/PerformanceCharts';
import AlertCenter from './components/AlertCenter';
import StatusFooter from './components/StatusFooter';
import AIAnomalyCard from './components/AIAnomalyCard';
import IncidentCenter from './components/IncidentCenter';
import PrivacyCenter from './components/PrivacyCenter';
import SaaSConnectivityCard from './components/SaaSConnectivityCard';
import SecurityEventsCenter from './components/SecurityEventsCenter';
import NetworkLatencyCard from './components/NetworkLatencyCard';
import RemediationCenter from './components/RemediationCenter';
import AgentCenter from './components/AgentCenter';
import LoginModal from './components/LoginModal';
import DemoModal from './components/DemoModal';
import {
  getHealth,
  getLatestMetrics,
  getMetricsHistory,
  getAlerts,
  getOpenAlerts,
  getLatestAnomaly,
  getLatestIncident,
  getIncidents,
  getCurrentUser,
  logout,
  getAuthToken,
} from './services/api';
import { formatTime } from './utils/formatters';
import { WifiOff, AlertCircle } from 'lucide-react';
import './App.css';

export default function App() {
  // State
  const [metrics, setMetrics] = useState(null);
  const [history, setHistory] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [openAlerts, setOpenAlerts] = useState([]);
  const [health, setHealth] = useState(null);
  const [anomalyData, setAnomalyData] = useState(null);
  const [latestIncidentData, setLatestIncidentData] = useState(null);
  const [incidentsList, setIncidentsList] = useState([]);
  const [incidentError, setIncidentError] = useState(null);
  const [isIncidentLoading, setIsIncidentLoading] = useState(false);

  const [historyLimit, setHistoryLimit] = useState(30);
  const [activeTab, setActiveTab] = useState('ALL');
  const [isConnected, setIsConnected] = useState(true);
  const [lastSyncTime, setLastSyncTime] = useState(null);
  const [errorMessage, setErrorMessage] = useState(null);

  // Authentication and modal state
  const [currentUser, setCurrentUser] = useState(null);
  const [isLoginOpen, setIsLoginOpen] = useState(false);
  const [isDemoOpen, setIsDemoOpen] = useState(false);

  // In-flight guard to prevent overlapping HTTP polling cycles
  const isFetchingRef = useRef(false);

  // Check existing session token on mount
  useEffect(() => {
    if (getAuthToken()) {
      getCurrentUser()
        .then((res) => {
          if (res?.user) setCurrentUser(res.user);
        })
        .catch(() => {});
    }
  }, []);

  /**
   * Fetch all dashboard data concurrently
   */
  const pollData = useCallback(async () => {
    // Overlap prevention: skip if previous request is still running
    if (isFetchingRef.current) return;
    isFetchingRef.current = true;

    try {
      const [
        healthRes,
        latestRes,
        historyRes,
        alertsRes,
        openAlertsRes,
        anomalyRes,
        latestIncidentRes,
        incidentsRes,
      ] = await Promise.all([
        getHealth().catch((e) => ({ error: e })),
        getLatestMetrics().catch((e) => ({ error: e })),
        getMetricsHistory(historyLimit).catch((e) => ({ error: e })),
        getAlerts('all', 50).catch((e) => ({ error: e })),
        getOpenAlerts().catch((e) => ({ error: e })),
        getLatestAnomaly().catch((e) => ({ error: e })),
        getLatestIncident().catch((e) => ({ error: e })),
        getIncidents('all', 50).catch((e) => ({ error: e })),
      ]);

      // Handle health failure
      if (healthRes.error) {
        setIsConnected(false);
        setErrorMessage('Cannot connect to local AlgoSafe API. Is run_api.py running?');
        return;
      }

      setIsConnected(true);
      setErrorMessage(null);
      setHealth(healthRes.data);

      if (latestRes.data) {
        setMetrics(latestRes.data);
      }

      if (historyRes.data) {
        setHistory(historyRes.data);
      }

      if (alertsRes.data) {
        setAlerts(alertsRes.data);
      }

      if (openAlertsRes.data) {
        setOpenAlerts(openAlertsRes.data);
      }

      if (anomalyRes.data) {
        setAnomalyData(anomalyRes.data);
      }

      if (latestIncidentRes.data) {
        setLatestIncidentData(latestIncidentRes.data);
        setIncidentError(null);
      } else if (latestIncidentRes.error) {
        setIncidentError(latestIncidentRes.error);
      }

      if (incidentsRes.data) {
        setIncidentsList(incidentsRes.data);
      }

      setLastSyncTime(formatTime(new Date().toISOString()));
    } catch (err) {
      console.error('[AlgoSafe App] Sync error:', err);
      setIsConnected(false);
      setErrorMessage(err.message || 'Connection failure');
    } finally {
      isFetchingRef.current = false;
    }
  }, [historyLimit]);

  // Initial fetch and 5-second interval polling
  useEffect(() => {
    pollData();

    const intervalId = setInterval(() => {
      // Don't poll if browser tab is backgrounded
      if (!document.hidden) {
        pollData();
      }
    }, 5000);

    // Resume immediately when user focuses tab
    const handleVisibilityChange = () => {
      if (!document.hidden) {
        pollData();
      }
    };
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      clearInterval(intervalId);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [pollData]);

  const hasCriticalOpenAlert = openAlerts.length > 0;
  const isCollectorStale = isConnected && health?.collector?.status === 'stale';

  return (
    <div className="dashboard-container">
      {/* 1. Header with branding & dual status (API + Collector) */}
      <Header
        isConnected={isConnected}
        isDegraded={hasCriticalOpenAlert || isCollectorStale}
        lastUpdated={lastSyncTime}
        openAlertCount={openAlerts.length}
        collectorInfo={health?.collector}
        currentUser={currentUser}
        onOpenLogin={() => setIsLoginOpen(true)}
        onLogout={() => {
          logout();
          setCurrentUser(null);
        }}
        onOpenDemo={() => setIsDemoOpen(true)}
        activeAgentsCount={health?.active_agents || 0}
      />

      {/* Disconnection Warning Banner: API Server Offline */}
      {!isConnected && (
        <div className="error-banner">
          <div className="error-banner-left">
            <WifiOff className="error-banner-icon" size={24} />
            <div className="error-banner-text">
              <h4>Local REST API Disconnected</h4>
              <p>{errorMessage || 'Check that python run_api.py is running on http://127.0.0.1:5000'}</p>
            </div>
          </div>
          <button className="btn-retry" onClick={pollData}>
            Retry Connection
          </button>
        </div>
      )}

      {/* Warning Banner: API is connected but Collector Agent is Inactive */}
      {isCollectorStale && (
        <div className="collector-warning-banner">
          <div className="collector-warning-left">
            <AlertCircle className="collector-warning-icon" size={22} />
            <div className="collector-warning-text">
              <h4>Collector Agent Inactive</h4>
              <p>
                No metrics recorded in the last{' '}
                <strong>{health?.collector?.seconds_since_last_seen ?? 20}s</strong> (timeout:{' '}
                {health?.collector?.timeout_threshold_seconds ?? 20}s). Is <code>python main.py</code> running?
              </p>
            </div>
          </div>
          <button className="btn-retry btn-amber" onClick={pollData}>
            Check Now
          </button>
        </div>
      )}

      {/* Hackathon Evaluation Scenario Navigation Tabs */}
      <nav className="dashboard-nav-tabs">
        {[
          { id: 'ALL', label: 'All Observability' },
          { id: 'INFRASTRUCTURE', label: 'Infrastructure & Alerts' },
          { id: 'ANOMALIES', label: 'AI Anomalies' },
          { id: 'INCIDENTS', label: 'Incident RCA' },
          { id: 'PRIVACY', label: 'Privacy Center (Scenario A)' },
          { id: 'SAAS', label: 'SaaS Outbox (Scenario B)' },
          { id: 'SECURITY', label: 'Security Events (Scenario C)' },
          { id: 'LATENCY', label: 'Network Latency (Scenario D)' },
          { id: 'REMEDIATION', label: 'Remediation (Scenario H)' },
          { id: 'AGENTS', label: 'Agent Management' },
        ].map((tab) => (
          <button
            key={tab.id}
            className={`nav-tab-btn ${activeTab === tab.id ? 'active' : ''}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>

      {/* 2. System Overview: 5 Live Metric Cards */}
      {(activeTab === 'ALL' || activeTab === 'INFRASTRUCTURE') && (
        <SystemOverview metrics={metrics} />
      )}

      {/* 2b. AI Anomaly Detection Card (Scenario E / Phase 4A) */}
      {(activeTab === 'ALL' || activeTab === 'ANOMALIES') && (
        <AIAnomalyCard anomalyData={anomalyData} />
      )}

      {/* 2c. Incident & Root-Cause Center (Scenario F / Phase 4C) */}
      {(activeTab === 'ALL' || activeTab === 'INCIDENTS') && (
        <IncidentCenter
          latestIncidentData={latestIncidentData}
          incidentsList={incidentsList}
          isLoading={isIncidentLoading}
          isStale={isCollectorStale}
          error={incidentError}
          onRefresh={() => {
            setIsIncidentLoading(true);
            pollData().finally(() => setIsIncidentLoading(false));
          }}
        />
      )}

      {/* Scenario A: Privacy Center */}
      {(activeTab === 'ALL' || activeTab === 'PRIVACY') && (
        <PrivacyCenter />
      )}

      {/* Scenario B: SaaS Connectivity & Persistent Outbox */}
      {(activeTab === 'ALL' || activeTab === 'SAAS') && (
        <SaaSConnectivityCard />
      )}

      {/* Scenario C: Security & Authentication Events */}
      {(activeTab === 'ALL' || activeTab === 'SECURITY') && (
        <SecurityEventsCenter />
      )}

      {/* Scenario D: Network Latency Monitoring */}
      {(activeTab === 'ALL' || activeTab === 'LATENCY') && (
        <NetworkLatencyCard />
      )}

      {/* Scenario H: Safe Remediation Center */}
      {(activeTab === 'ALL' || activeTab === 'REMEDIATION') && (
        <RemediationCenter activeIncident={latestIncidentData?.active_incident} />
      )}

      {/* Edge / Host Agent Management */}
      {(activeTab === 'ALL' || activeTab === 'AGENTS') && (
        <AgentCenter currentUser={currentUser} />
      )}

      {/* 3. Historical Performance Charts */}
      {(activeTab === 'ALL' || activeTab === 'INFRASTRUCTURE') && (
        <PerformanceCharts
          history={history}
          limit={historyLimit}
          onLimitChange={setHistoryLimit}
        />
      )}

      {/* 4. Alert Center: Active Alerts & Full Log */}
      {(activeTab === 'ALL' || activeTab === 'INFRASTRUCTURE') && (
        <AlertCenter alerts={alerts} openAlerts={openAlerts} />
      )}

      {/* 5. Status & Privacy Footer */}
      <StatusFooter metrics={metrics} health={health} />

      {/* 6. Judge / Admin Modals */}
      <LoginModal
        isOpen={isLoginOpen}
        onClose={() => setIsLoginOpen(false)}
        onLoginSuccess={(user) => setCurrentUser(user)}
      />

      <DemoModal
        isOpen={isDemoOpen}
        onClose={() => setIsDemoOpen(false)}
        onRefreshData={pollData}
      />
    </div>
  );
}
