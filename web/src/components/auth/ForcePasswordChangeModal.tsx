import { useState, type FormEvent } from 'react';
import { useAuthStore } from '../../store/authStore';
import { api } from '../../api/client';

export default function ForcePasswordChangeModal() {
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const clearMustChangePassword = useAuthStore((s) => s.clearMustChangePassword);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (newPassword.length < 8) {
      setError('Password must be at least 8 characters');
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match');
      return;
    }

    setIsLoading(true);
    try {
      await api.changePassword(newPassword);
      clearMustChangePassword();
    } catch (err: any) {
      setError(err.message || 'Failed to change password');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div style={{
      position: 'fixed',
      inset: 0,
      zIndex: 10000,
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      background: 'rgba(0, 0, 0, 0.85)',
      backdropFilter: 'blur(4px)',
      fontFamily: 'var(--font-sans)',
    }}>
      <div style={{
        width: '420px',
        background: '#0d0d0d',
        border: '1px solid #cc0000',
        borderRadius: '12px',
        padding: '40px',
        boxShadow: '0 8px 32px rgba(204, 0, 0, 0.2)',
      }}>
        <div style={{
          textAlign: 'center',
          marginBottom: '24px',
        }}>
          <div style={{
            color: '#cc0000',
            fontSize: '13px',
            fontWeight: 700,
            textTransform: 'uppercase',
            letterSpacing: '1px',
            marginBottom: '8px',
          }}>
            Password Change Required
          </div>
          <div style={{
            color: '#888',
            fontSize: '12px',
            lineHeight: 1.5,
          }}>
            You must change your password before continuing.
            Choose a strong password with at least 8 characters.
          </div>
        </div>

        <form onSubmit={handleSubmit}>
          <div style={{ marginBottom: '16px' }}>
            <label style={{
              display: 'block',
              color: '#808080',
              fontSize: '11px',
              fontWeight: 600,
              marginBottom: '6px',
              textTransform: 'uppercase',
              letterSpacing: '0.5px',
            }}>
              New Password
            </label>
            <input
              className="input"
              type="password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder="Enter new password"
              autoFocus
              required
            />
          </div>

          <div style={{ marginBottom: '24px' }}>
            <label style={{
              display: 'block',
              color: '#808080',
              fontSize: '11px',
              fontWeight: 600,
              marginBottom: '6px',
              textTransform: 'uppercase',
              letterSpacing: '0.5px',
            }}>
              Confirm Password
            </label>
            <input
              className="input"
              type="password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Confirm new password"
              required
            />
          </div>

          {error && (
            <div style={{
              background: '#1a0000',
              border: '1px solid #cc0000',
              borderRadius: '4px',
              padding: '10px 14px',
              color: '#ff3333',
              fontSize: '12px',
              marginBottom: '16px',
            }}>
              {error}
            </div>
          )}

          <button
            type="submit"
            className="btn btn--primary btn--large"
            style={{ width: '100%' }}
            disabled={isLoading || !newPassword || !confirmPassword}
          >
            {isLoading ? (
              <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '8px' }}>
                <span className="spinner" style={{ width: '16px', height: '16px', borderWidth: '2px' }} />
                UPDATING...
              </span>
            ) : 'CHANGE PASSWORD'}
          </button>
        </form>
      </div>
    </div>
  );
}
