import React, { useState, useEffect } from 'react';
import { Server, Radio, ShieldCheck, ShieldAlert, Key, Plus, RefreshCw, Check, Copy } from 'lucide-react';
import { getAgents, createEnrollmentToken, revokeAgent } from '../services/api';

export default function AgentCenter({ currentUser }) {
  const [agents, setAgents] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [newToken, setNewToken] = useState(null);
  const [copied, setCopied] = useState(false);
  const [actionError, setActionError] = useState(null);

  const fetchAgents = async () => {
    setIsLoading(true);
    setActionError(null);
    try {
      const res = await getAgents();
      setAgents(res?.data || []);
    } catch (e) {
      setActionError(e.message || 'Failed to fetch agent list.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchAgents();
    const interval = setInterval(fetchAgents, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleGenerateToken = async () => {
    setActionError(null);
    try {
      const res = await createEnrollmentToken();
      setNewToken(res.token);
      setCopied(false);
    } catch (e) {
      setActionError(e.message || 'Failed to generate enrollment token.');
    }
  };

  const handleRevoke = async (agentId) => {
    if (!window.confirm(`Revoke credentials for agent '${agentId}'? This agent will be barred from transmitting telemetry.`)) {
      return;
    }
    setActionError(null);
    try {
      await revokeAgent(agentId);
      await fetchAgents();
    } catch (e) {
      setActionError(e.message || 'Failed to revoke agent.');
    }
  };

  const copyToClipboard = (text) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 3000);
  };

  const isAdmin = currentUser?.role === 'admin';

  return (
    <div className="agent-center-card">
      <div className="agent-center-header">
        <div className="agent-header-title">
          <Server className="agent-header-icon" size={24} />
          <div>
            <h3>Connected Monitoring Agents</h3>
            <p className="agent-subtitle">
              Live Edge & Host Infrastructure Monitoring Agents • Authenticated HTTPS Ingestion
            </p>
          </div>
        </div>

        <div className="agent-header-actions">
          <button className="btn-refresh-agents" onClick={fetchAgents} disabled={isLoading}>
            <RefreshCw size={15} className={isLoading ? 'spin' : ''} />
            <span>Refresh</span>
          </button>
          {isAdmin && (
            <button className="btn-create-token" onClick={handleGenerateToken}>
              <Plus size={15} />
              <span>Enroll New Agent</span>
            </button>
          )}
        </div>
      </div>

      {actionError && (
        <div className="agent-error-banner">
          <span>{actionError}</span>
        </div>
      )}

      {/* Generated Token Banner */}
      {newToken && (
        <div className="enrollment-token-banner">
          <div className="enrollment-token-info">
            <Key size={18} className="token-icon" />
            <div>
              <strong>Single-Use Agent Enrollment Token Created:</strong>
              <div className="token-code-row">
                <code className="token-code">{newToken}</code>
                <button
                  className="btn-copy-token"
                  onClick={() => copyToClipboard(`python run_agent.py --enroll ${newToken}`)}
                >
                  {copied ? <Check size={14} /> : <Copy size={14} />}
                  <span>{copied ? 'Copied Command!' : 'Copy Startup Command'}</span>
                </button>
              </div>
              <small className="token-hint">
                Run: <code>python run_agent.py --cloud &lt;API_URL&gt; --enroll {newToken}</code>
              </small>
            </div>
          </div>
          <button className="btn-dismiss" onClick={() => setNewToken(null)}>✕</button>
        </div>
      )}

      {/* Agent Ledger Table */}
      <div className="agent-table-wrapper">
        <table className="agent-table">
          <thead>
            <tr>
              <th>Status</th>
              <th>Agent ID</th>
              <th>Hostname</th>
              <th>OS / Architecture</th>
              <th>Enrolled At</th>
              <th>Last Heartbeat</th>
              <th>Last Telemetry</th>
              {isAdmin && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {agents.length === 0 ? (
              <tr>
                <td colSpan={isAdmin ? 8 : 7} className="agent-empty-cell">
                  {isLoading ? 'Loading agents...' : 'No external agents enrolled yet. Local collector is active.'}
                </td>
              </tr>
            ) : (
              agents.map((ag) => {
                const isRevoked = ag.is_revoked || ag.status === 'REVOKED';
                return (
                  <tr key={ag.id || ag.agent_id} className={isRevoked ? 'agent-row-revoked' : ''}>
                    <td>
                      {isRevoked ? (
                        <span className="agent-status-badge revoked">
                          <ShieldAlert size={13} /> REVOKED
                        </span>
                      ) : (
                        <span className="agent-status-badge active">
                          <Radio size={13} className="pulse" /> ACTIVE
                        </span>
                      )}
                    </td>
                    <td>
                      <code className="agent-id-code">{ag.agent_id}</code>
                    </td>
                    <td><strong>{ag.hostname}</strong></td>
                    <td className="agent-os-cell">{ag.os_info}</td>
                    <td className="agent-date-cell">{ag.enrolled_at ? new Date(ag.enrolled_at).toLocaleTimeString() : '—'}</td>
                    <td className="agent-date-cell">{ag.last_heartbeat ? new Date(ag.last_heartbeat).toLocaleTimeString() : '—'}</td>
                    <td className="agent-date-cell">{ag.last_telemetry_at ? new Date(ag.last_telemetry_at).toLocaleTimeString() : 'Waiting'}</td>
                    {isAdmin && (
                      <td>
                        {!isRevoked && (
                          <button
                            className="btn-revoke-agent"
                            onClick={() => handleRevoke(ag.agent_id)}
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
