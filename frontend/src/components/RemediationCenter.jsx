import React, { useState, useEffect } from 'react';
import { Wrench, ShieldAlert, CheckCircle2, XCircle, RotateCcw, Play, RefreshCw, FileText } from 'lucide-react';
import {
  getRemediationProposals,
  proposeRemediation,
  approveRemediation,
  rejectRemediation,
  simulateRemediation,
  rollbackRemediation,
} from '../services/api';
import { formatTime } from '../utils/formatters';

export default function RemediationCenter({ activeIncident }) {
  const [proposals, setProposals] = useState([]);
  const [isLoading, setIsLoading] = useState(false);
  const [actionOutput, setActionOutput] = useState(null);

  const fetchProposals = async () => {
    setIsLoading(true);
    try {
      const res = await getRemediationProposals(20);
      if (res?.data) {
        setProposals(res.data);
      }
    } catch (e) {
      console.error('Failed to fetch remediation proposals', e);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchProposals();
  }, []);

  const handleProposeForIncident = async (actionType, desc) => {
    try {
      await proposeRemediation(actionType, desc, activeIncident?.id || 1);
      setActionOutput(`Proposed safe remediation simulation: ${actionType}`);
      fetchProposals();
    } catch (e) {
      console.error(e);
    }
  };

  const handleApprove = async (remId) => {
    try {
      await approveRemediation(remId, 'operator_admin');
      setActionOutput(`Remediation proposal ${remId} approved by operator.`);
      fetchProposals();
    } catch (e) {
      console.error(e);
    }
  };

  const handleReject = async (remId) => {
    try {
      await rejectRemediation(remId, 'operator_admin');
      setActionOutput(`Remediation proposal ${remId} rejected.`);
      fetchProposals();
    } catch (e) {
      console.error(e);
    }
  };

  const handleSimulate = async (remId) => {
    try {
      const res = await simulateRemediation(remId);
      if (res?.data?.simulation_output) {
        setActionOutput(res.data.simulation_output);
      }
      fetchProposals();
    } catch (e) {
      console.error(e);
    }
  };

  const handleRollback = async (remId) => {
    try {
      const res = await rollbackRemediation(remId);
      if (res?.data?.message) {
        setActionOutput(`[ROLLBACK] ${res.data.message}`);
      }
      fetchProposals();
    } catch (e) {
      console.error(e);
    }
  };

  return (
    <section className="remediation-center-section">
      <div className="section-header">
        <div className="section-title-with-badge">
          <div className="incident-title-icon-wrap remediation-icon-wrap">
            <Wrench size={22} className="incident-header-icon" />
          </div>
          <div>
            <div className="incident-title-row">
              <h2 className="section-title">Safe Remediation Simulator & Policy Guardrails</h2>
              <span className="incident-count-badge remediation-guard-badge">
                SIMULATION SAFEGUARDS ENFORCED
              </span>
            </div>
            <p className="incident-subtitle">
              Policy checking, operator approval workflow, immutable audit trails, and simulated rollbacks (Zero Real OS Changes)
            </p>
          </div>
        </div>

        <div className="header-right-tools">
          <button className="btn-refresh-sm" onClick={fetchProposals} title="Refresh Proposals">
            <RefreshCw size={14} className={isLoading ? 'spin-icon' : ''} />
          </button>
        </div>
      </div>

      {actionOutput && (
        <div className="saas-action-alert remediation-output-alert font-mono">
          <span>{actionOutput}</span>
          <button className="btn-dismiss" onClick={() => setActionOutput(null)}>×</button>
        </div>
      )}

      {/* Propose Action Quick Bar */}
      <div className="sec-simulator-bar">
        <span className="sec-bar-label"><Wrench size={15} /> Propose Safe Simulation:</span>
        <div className="sec-btn-group">
          <button
            className="btn-sec-action"
            onClick={() => handleProposeForIncident('THROTTLE_WORKLOAD_SIMULATION', 'Model synthetic cgroup CPU cap at 50% for high compute process.')}
          >
            + Throttle CPU Workload
          </button>
          <button
            className="btn-sec-action"
            onClick={() => handleProposeForIncident('RATE_LIMIT_SOURCE_SIMULATION', 'Model token-bucket ingress rate limiting for suspicious authentication source.')}
          >
            + Rate-Limit Source
          </button>
          <button
            className="btn-sec-action"
            onClick={() => handleProposeForIncident('CLEAR_TEMP_CACHE_SIMULATION', 'Model safe transient cache eviction for memory pressure.')}
          >
            + Clear Temp Cache
          </button>
          <button
            className="btn-sec-action"
            onClick={() => handleProposeForIncident('DIAGNOSTIC_TRACE_SIMULATION', 'Run synthetic diagnostic traceroute for network latency investigation.')}
          >
            + Run Diagnostic Trace
          </button>
        </div>
      </div>

      {/* Proposals & Audit Table */}
      <div className="privacy-card remediation-table-card">
        <h3 className="card-subtitle"><FileText size={16} /> Remediation Proposal Ledger & Simulation History</h3>
        <p className="hint-text">Every action is policy-checked. Dangerous real execution commands are strictly blocked.</p>

        <div className="audit-table-wrapper">
          <table className="audit-table font-mono">
            <thead>
              <tr>
                <th>ID</th>
                <th>Incident</th>
                <th>Action Type & Description</th>
                <th>Policy Check</th>
                <th>Approval</th>
                <th>Simulation Status</th>
                <th>Workflow Actions</th>
              </tr>
            </thead>
            <tbody>
              {proposals.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-table-cell">No remediation proposals yet. Propose an action above.</td>
                </tr>
              ) : (
                proposals.map((prop) => (
                  <tr key={prop.id}>
                    <td>{prop.remediation_id}</td>
                    <td>{prop.incident_id ? `#${prop.incident_id}` : 'General'}</td>
                    <td className="details-cell">
                      <strong>{prop.action_type}</strong>
                      <div className="text-secondary">{prop.description}</div>
                    </td>
                    <td>
                      <span className={`policy-tag tag-${prop.policy_result?.toLowerCase()}`}>
                        {prop.policy_result}
                      </span>
                    </td>
                    <td>
                      <span className={`approval-tag tag-${prop.approval_status?.toLowerCase()}`}>
                        {prop.approval_status}
                      </span>
                    </td>
                    <td>
                      <span className={`sim-status-tag tag-${prop.simulation_status?.toLowerCase()}`}>
                        {prop.simulation_status}
                      </span>
                    </td>
                    <td className="workflow-actions-cell">
                      {prop.approval_status === 'PENDING' && (
                        <div className="btn-workflow-row">
                          <button
                            className="btn-wf-approve"
                            onClick={() => handleApprove(prop.remediation_id)}
                            title="Approve Simulation"
                          >
                            <CheckCircle2 size={13} /> Approve
                          </button>
                          <button
                            className="btn-wf-reject"
                            onClick={() => handleReject(prop.remediation_id)}
                            title="Reject Simulation"
                          >
                            <XCircle size={13} /> Reject
                          </button>
                        </div>
                      )}

                      {prop.approval_status === 'APPROVED' && prop.simulation_status === 'PENDING' && (
                        <button
                          className="btn-wf-exec"
                          onClick={() => handleSimulate(prop.remediation_id)}
                        >
                          <Play size={13} /> Execute Simulation
                        </button>
                      )}

                      {prop.simulation_status === 'EXECUTED' && (
                        <button
                          className="btn-wf-rollback"
                          onClick={() => handleRollback(prop.remediation_id)}
                        >
                          <RotateCcw size={13} /> Simulate Rollback
                        </button>
                      )}

                      {prop.simulation_status === 'ROLLED_BACK' && (
                        <span className="text-secondary text-sm">Rolled Back</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
}
