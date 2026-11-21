import React, { useState } from 'react';
import { Lock, UserCheck, Shield, AlertCircle, X } from 'lucide-react';
import { login, demoLogin } from '../services/api';

export default function LoginModal({ isOpen, onClose, onLoginSuccess }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  if (!isOpen) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError(null);
    setIsSubmitting(true);
    try {
      const data = await login(username, password);
      onLoginSuccess(data.user);
      onClose();
    } catch (err) {
      setError(err.message || 'Login failed. Please check credentials.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleQuickJudgeLogin = async () => {
    setError(null);
    setIsSubmitting(true);
    try {
      const data = await demoLogin('judge');
      onLoginSuccess(data.user);
      onClose();
    } catch (err) {
      setError(err.message || 'Judge evaluation login failed.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleQuickAdminLogin = async () => {
    setError(null);
    setIsSubmitting(true);
    try {
      const data = await demoLogin('admin');
      onLoginSuccess(data.user);
      onClose();
    } catch (err) {
      setError(err.message || 'Admin evaluation login failed.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop">
      <div className="login-modal-card">
        <div className="login-modal-header">
          <div className="login-title-row">
            <Lock className="login-icon" size={22} />
            <h3>Sign in to AlgoSafe AIOps</h3>
          </div>
          <button className="btn-close-modal" onClick={onClose}>
            <X size={18} />
          </button>
        </div>

        <p className="login-desc">
          Authenticated access for Hackathon Judges and System Administrators.
        </p>

        {error && (
          <div className="login-error-box">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="login-form">
          <div className="form-group">
            <label>Username</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="e.g. admin or judge"
              required
            />
          </div>

          <div className="form-group">
            <label>Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••••••"
              required
            />
          </div>

          <button type="submit" className="btn-login-submit" disabled={isSubmitting}>
            {isSubmitting ? 'Authenticating...' : 'Sign In'}
          </button>
        </form>

        <div className="quick-login-divider">
          <span>Or evaluate with 1-click access</span>
        </div>

        <div className="quick-login-actions">
          <button
            type="button"
            className="btn-quick-judge"
            onClick={handleQuickJudgeLogin}
            disabled={isSubmitting}
          >
            <UserCheck size={16} />
            <span>1-Click Sign in as Judge</span>
          </button>

          <button
            type="button"
            className="btn-quick-admin"
            onClick={handleQuickAdminLogin}
            disabled={isSubmitting}
          >
            <Shield size={16} />
            <span>Sign in as Admin</span>
          </button>
        </div>
      </div>
    </div>
  );
}
