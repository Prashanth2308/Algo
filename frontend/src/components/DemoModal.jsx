import React, { useState } from 'react';
import { Play, CheckCircle, AlertTriangle, X, Terminal, Cpu, Shield, Key, Network, RefreshCw } from 'lucide-react';
import { triggerDemoScenario } from '../services/api';

export default function DemoModal({ isOpen, onClose, onRefreshData }) {
  const [runningScenario, setRunningScenario] = useState(null);
  const [lastResult, setLastResult] = useState(null);
  const [error, setError] = useState(null);

  if (!isOpen) return null;

  const scenarios = [
    { id: 'A', name: 'Scenario A: Secret Detection & Redaction', icon: Key, desc: 'Scans text for API keys/JWTs, redacts into labels, audits without storing secrets.' },
    { id: 'B', name: 'Scenario B: SaaS Outage & Recovery', icon: Network, desc: 'Simulates upstream outage, buffers telemetry in local outbox, flushes on recovery.' },
    { id: 'C', name: 'Scenario C: Repeated Failed Logins', icon: Shield, desc: 'Generates failed logins, escalates risk to HIGH, HMAC-pseudonymizes username & IP.' },
    { id: 'D', name: 'Scenario D: Network Latency Spike', icon: Network, desc: 'Injects round-trip latency probe (68.5ms), baseline comparison & hypothesis.' },
    { id: 'E', name: 'Scenario E: Isolation Forest Anomaly', icon: Cpu, desc: 'Local unsupervised ML divergence (+4.2σ CPU, +3.8σ upload) with recommendations.' },
    { id: 'F', name: 'Scenario F: Alert Correlation & Recovery', icon: RefreshCw, desc: 'Correlates threshold alerts into root-cause incident & advances 6-cycle recovery.' },
    { id: 'G', name: 'Scenario G: Duplicate & Out-of-Order', icon: Terminal, desc: 'Replays identical event hash to verify persistent rejection & late event ordering.' },
    { id: 'H', name: 'Scenario H: Safe Remediation Simulation', icon: Play, desc: 'Evaluates policy, simulates cgroup workload throttle (dry run) & rolls back.' },
  ];

  const handleRunScenario = async (scId) => {
    setRunningScenario(scId);
    setError(null);
    setLastResult(null);
    try {
      const res = await triggerDemoScenario(scId);
      setLastResult(res);
      if (onRefreshData) onRefreshData();
    } catch (e) {
      setError(e.message || `Failed to execute scenario ${scId}`);
    } finally {
      setRunningScenario(null);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="demo-modal-card">
        <div className="demo-modal-header">
          <div className="demo-title-row">
            <Play className="demo-header-icon" size={22} />
            <div>
              <h3>Judge Demonstration Control Panel</h3>
              <p className="demo-modal-sub">
                Execute End-to-End Scenarios (A through H) against live isolated simulator
              </p>
            </div>
          </div>
          <button className="btn-close-modal" onClick={onClose}>
            <X size={18} />
          </button>
        </div>

        {error && (
          <div className="demo-error-banner">
            <AlertTriangle size={16} />
            <span>{error}</span>
          </div>
        )}

        {lastResult && (
          <div className="demo-success-banner">
            <CheckCircle size={16} className="success-icon" />
            <div>
              <strong>Scenario {lastResult.scenario} Executed Successfully:</strong>
              <pre className="demo-output-json">{JSON.stringify(lastResult.result, null, 2)}</pre>
            </div>
          </div>
        )}

        <div className="scenarios-grid">
          {scenarios.map((sc) => {
            const Icon = sc.icon;
            const isCurrent = runningScenario === sc.id;
            return (
              <div key={sc.id} className="scenario-item-card">
                <div className="scenario-card-header">
                  <span className="scenario-code-badge">{sc.id}</span>
                  <strong>{sc.name}</strong>
                </div>
                <p className="scenario-card-desc">{sc.desc}</p>
                <button
                  className="btn-run-scenario"
                  onClick={() => handleRunScenario(sc.id)}
                  disabled={isCurrent}
                >
                  <Icon size={14} className={isCurrent ? 'spin' : ''} />
                  <span>{isCurrent ? 'Executing...' : `Trigger Scenario ${sc.id}`}</span>
                </button>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
