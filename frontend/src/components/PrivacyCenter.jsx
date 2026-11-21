import React, { useState, useEffect } from 'react';
import { ShieldCheck, ShieldAlert, Lock, Eye, FileText, CheckCircle2, AlertOctagon, RefreshCw } from 'lucide-react';
import { scanLogText, getPrivacyAudits } from '../services/api';
import { formatTime } from '../utils/formatters';

export default function PrivacyCenter() {
  const [logInput, setLogInput] = useState('Error in worker: password=SuperSecret123! token=ghp_998877665544332211aabbcc');
  const [scanResult, setScanResult] = useState(null);
  const [isScanning, setIsScanning] = useState(false);
  const [auditLogs, setAuditLogs] = useState([]);
  const [isLoadingAudits, setIsLoadingAudits] = useState(false);

  const fetchAudits = async () => {
    setIsLoadingAudits(true);
    try {
      const res = await getPrivacyAudits(10);
      if (res?.data) {
        setAuditLogs(res.data);
      }
    } catch (e) {
      console.error('Failed to fetch privacy audits', e);
    } finally {
      setIsLoadingAudits(false);
    }
  };

  useEffect(() => {
    fetchAudits();
  }, []);

  const handleScan = async () => {
    setIsScanning(true);
    try {
      const res = await scanLogText(logInput);
      if (res?.data) {
        setScanResult(res.data);
        fetchAudits();
      }
    } catch (e) {
      console.error('Scan failed', e);
    } finally {
      setIsScanning(false);
    }
  };

  return (
    <section className="privacy-center-section">
      <div className="section-header">
        <div className="section-title-with-badge">
          <div className="incident-title-icon-wrap privacy-icon-wrap">
            <Lock size={22} className="incident-header-icon" />
          </div>
          <div>
            <div className="incident-title-row">
              <h2 className="section-title">Privacy Center & Secret Scanner</h2>
              <span className="incident-count-badge privacy-guard-badge">
                <ShieldCheck size={14} /> Strict Closed Allowlist
              </span>
            </div>
            <p className="incident-subtitle">
              Deep regex credential detection, zero-secret persistence, and fail-closed export gates
            </p>
          </div>
        </div>

        <div className="header-right-tools">
          <div className="incident-privacy-pill">
            <ShieldCheck size={14} className="privacy-pill-icon" />
            <span>Zero Raw Secret Storage • 100% Local Redaction</span>
          </div>
        </div>
      </div>

      <div className="privacy-demo-grid">
        {/* Interactive Ingestion & Redaction Panel */}
        <div className="privacy-card log-tester-card">
          <h3 className="card-subtitle"><Eye size={16} /> Live Secret Redaction & Policy Evaluation</h3>
          <p className="hint-text">
            Type or paste log telemetry containing sensitive tokens (API keys, passwords, JWTs, Bearer tokens).
          </p>

          <textarea
            className="log-textarea font-mono"
            rows={3}
            value={logInput}
            onChange={(e) => setLogInput(e.target.value)}
            placeholder="Enter raw log text..."
          />

          <div className="tester-btn-row">
            <button className="btn-scan" onClick={handleScan} disabled={isScanning}>
              {isScanning ? 'Scanning...' : 'Scan & Evaluate Export Policy'}
            </button>
            <button
              className="btn-preset"
              onClick={() => setLogInput('worker auth error: client_secret="sk-live-999988887777"')}
            >
              Preset: API Key
            </button>
            <button
              className="btn-preset"
              onClick={() => setLogInput('Clean telemetry: 120 requests/sec served, 0 errors.')}
            >
              Preset: Clean Log
            </button>
          </div>

          {scanResult && (
            <div className={`scan-result-box ${scanResult.secrets_detected ? 'result-detected' : 'result-clean'}`}>
              <div className="result-header">
                <div className="result-badge-row">
                  {scanResult.secrets_detected ? (
                    <span className="badge-secret-detected">
                      <AlertOctagon size={14} /> Secret Detected ({scanResult.detected_categories.join(', ')})
                    </span>
                  ) : (
                    <span className="badge-clean">
                      <CheckCircle2 size={14} /> Clean Telemetry
                    </span>
                  )}

                  <span className={`badge-export ${scanResult.export_permitted ? 'export-allowed' : 'export-blocked'}`}>
                    Export Status: {scanResult.export_permitted ? 'PERMITTED' : 'BLOCKED (FAIL-CLOSED)'}
                  </span>
                </div>
              </div>

              <div className="redacted-preview">
                <span className="preview-label">Redacted Output (Safe for Storage/Audit):</span>
                <pre className="font-mono">{scanResult.redacted_text}</pre>
              </div>
            </div>
          )}
        </div>

        {/* Immutable Audit Log Table */}
        <div className="privacy-card audit-log-card">
          <div className="card-header-row">
            <h3 className="card-subtitle"><FileText size={16} /> Privacy Audit Log (Zero-Secret Audit)</h3>
            <button className="btn-refresh-sm" onClick={fetchAudits} title="Refresh Audits">
              <RefreshCw size={13} className={isLoadingAudits ? 'spin-icon' : ''} />
            </button>
          </div>
          <p className="hint-text">Immutable records of detected categories and enforcement actions without storing secret values.</p>

          <div className="audit-table-wrapper">
            <table className="audit-table font-mono">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Category</th>
                  <th>Action</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="empty-table-cell">No privacy audit records yet.</td>
                  </tr>
                ) : (
                  auditLogs.map((log) => (
                    <tr key={log.id}>
                      <td>{formatTime(log.timestamp)}</td>
                      <td><span className="category-pill">{log.category}</span></td>
                      <td>
                        <span className={`action-tag ${log.action === 'EXPORT_BLOCKED' ? 'tag-blocked' : 'tag-permitted'}`}>
                          {log.action}
                        </span>
                      </td>
                      <td className="details-cell">{log.details}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
}
