/**
 * AlgoSafe — services/api.js
 * Fetch client for the local & cloud Flask REST API.
 * Uses relative URL paths for Vite's proxy (/api) or connects directly
 * to a configured cloud backend via VITE_API_URL.
 */

const API_BASE_URL = (import.meta.env.VITE_API_URL || '').replace(/\/$/, '') + '/api';

export function getAuthToken() {
  try {
    return localStorage.getItem('algosafe_auth_token');
  } catch {
    return null;
  }
}

export function setAuthToken(token) {
  try {
    if (token) localStorage.setItem('algosafe_auth_token', token);
    else localStorage.removeItem('algosafe_auth_token');
  } catch {}
}

export function clearAuthToken() {
  setAuthToken(null);
}

/**
 * Generic fetch wrapper with JSON parsing, auth token header, and error handling.
 */
async function request(endpoint, options = {}) {
  const url = `${API_BASE_URL}${endpoint}`;
  const token = getAuthToken();
  const headers = {
    'Accept': 'application/json',
    ...(options.headers || {}),
  };
  if (token && !headers['Authorization']) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  try {
    const response = await fetch(url, {
      ...options,
      headers,
    });

    const data = await response.json();
    if (!response.ok) {
      const errorMsg = data?.error?.message || `HTTP ${response.status}: Request failed`;
      throw new Error(errorMsg);
    }
    return data;
  } catch (err) {
    console.error(`[AlgoSafe API] Error on ${endpoint}:`, err);
    throw err;
  }
}

/**
 * GET /api/health
 */
export async function getHealth() {
  return request('/health');
}

/**
 * GET /api/metrics/latest
 */
export async function getLatestMetrics() {
  return request('/metrics/latest');
}

/**
 * GET /api/metrics/history?limit=N
 */
export async function getMetricsHistory(limit = 30) {
  return request(`/metrics/history?limit=${encodeURIComponent(limit)}`);
}

/**
 * GET /api/alerts?status=<open|resolved|all>&limit=N
 */
export async function getAlerts(status = 'all', limit = 50) {
  return request(`/alerts?status=${encodeURIComponent(status)}&limit=${encodeURIComponent(limit)}`);
}

/**
 * GET /api/alerts/open
 */
export async function getOpenAlerts() {
  return request('/alerts/open');
}

/**
 * GET /api/anomalies/latest
 */
export async function getLatestAnomaly() {
  return request('/anomalies/latest');
}

/**
 * GET /api/anomalies?status=<open|resolved|all>&limit=N
 */
export async function getAnomalies(status = 'all', limit = 50) {
  return request(`/anomalies?status=${encodeURIComponent(status)}&limit=${encodeURIComponent(limit)}`);
}

/**
 * GET /api/incidents/latest
 */
export async function getLatestIncident() {
  return request('/incidents/latest');
}

/**
 * GET /api/incidents?status=<open|resolved|all>&limit=N
 */
export async function getIncidents(status = 'all', limit = 50) {
  return request(`/incidents?status=${encodeURIComponent(status)}&limit=${encodeURIComponent(limit)}`);
}

/**
 * GET /api/incidents/:id
 */
export async function getIncidentById(incidentId) {
  return request(`/incidents/${encodeURIComponent(incidentId)}`);
}

// -----------------------------------------------------------------------------
// Scenario A: Privacy Center API
// -----------------------------------------------------------------------------

export async function scanLogText(logLine) {
  return request('/privacy/scan-log', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ log_line: logLine }),
  });
}

export async function getPrivacyAudits(limit = 50) {
  return request(`/privacy/audit-log?limit=${encodeURIComponent(limit)}`);
}

export async function testExportPayload(payload) {
  return request('/privacy/test-export', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ payload }),
  });
}

// -----------------------------------------------------------------------------
// Scenario B: SaaS Connectivity API
// -----------------------------------------------------------------------------

export async function getSaaSStatus() {
  return request('/saas/status');
}

export async function toggleSaaSReceiver(online) {
  return request('/saas/toggle-receiver', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ online }),
  });
}

export async function enqueueSaaSDemo(payload) {
  return request('/saas/enqueue-demo', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ payload }),
  });
}

export async function flushSaaSOutbox() {
  return request('/saas/flush', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
  });
}

// -----------------------------------------------------------------------------
// Scenario C: Security Events API
// -----------------------------------------------------------------------------

export async function ingestAuthEvent(event) {
  return request('/security/auth-event', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(event),
  });
}

export async function getSecurityEvents(riskLevel, limit = 50) {
  const query = riskLevel ? `?risk_level=${encodeURIComponent(riskLevel)}&limit=${encodeURIComponent(limit)}` : `?limit=${encodeURIComponent(limit)}`;
  return request(`/security/events${query}`);
}

export async function getSecuritySummary() {
  return request('/security/summary');
}

// -----------------------------------------------------------------------------
// Scenario D: Network Latency API
// -----------------------------------------------------------------------------

export async function getLatestLatency() {
  return request('/latency/latest');
}

export async function getLatencyHistory(limit = 50) {
  return request(`/latency/history?limit=${encodeURIComponent(limit)}`);
}

export async function probeLatency(mockMs, target) {
  return request('/latency/probe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mock_ms: mockMs, target }),
  });
}

// -----------------------------------------------------------------------------
// Scenario H: Safe Remediation API
// -----------------------------------------------------------------------------

export async function getRemediationProposals(limit = 50) {
  return request(`/remediation/proposals?limit=${encodeURIComponent(limit)}`);
}

export async function proposeRemediation(actionType, description, incidentId) {
  return request('/remediation/propose', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ action_type: actionType, description, incident_id: incidentId }),
  });
}

export async function approveRemediation(remediationId, operator = 'security_operator') {
  return request('/remediation/approve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ remediation_id: remediationId, operator }),
  });
}

export async function rejectRemediation(remediationId, operator = 'security_operator') {
  return request('/remediation/reject', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ remediation_id: remediationId, operator }),
  });
}

export async function simulateRemediation(remediationId) {
  return request('/remediation/simulate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ remediation_id: remediationId }),
  });
}

export async function rollbackRemediation(remediationId) {
  return request('/remediation/rollback', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ remediation_id: remediationId }),
  });
}

// -----------------------------------------------------------------------------
// User Authentication & Session
// -----------------------------------------------------------------------------

export async function login(username, password) {
  const data = await request('/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });
  if (data?.token) {
    setAuthToken(data.token);
  }
  return data;
}

export async function getAuthDemoStatus() {
  return request('/auth/demo-status');
}

export async function demoLogin(role = 'judge') {
  const data = await request('/auth/demo-login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ role }),
  });
  if (data?.token) {
    setAuthToken(data.token);
  }
  return data;
}

export async function getCurrentUser() {
  return request('/auth/me');
}

export function logout() {
  clearAuthToken();
}

// -----------------------------------------------------------------------------
// Agent Management API
// -----------------------------------------------------------------------------

export async function getAgents() {
  return request('/agents');
}

export async function createEnrollmentToken() {
  return request('/agents/enrollment-token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
}

export async function revokeAgent(agentId) {
  return request(`/agents/${encodeURIComponent(agentId)}/revoke`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
}

// -----------------------------------------------------------------------------
// Demonstration Mode API
// -----------------------------------------------------------------------------

export async function getDemoStatus() {
  return request('/demo/status');
}

export async function triggerDemoScenario(scenario) {
  return request('/demo/trigger', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ scenario }),
  });
}
