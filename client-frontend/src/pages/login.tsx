import React, { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { useAuth } from '../auth';

type EnrollmentResponse = { sessionId: string; authUrl: string; expiresAt: string };

async function readJSON<T>(response: Response, fallback: string): Promise<T> {
  let data: (T & { message?: string }) | undefined;
  try {
    data = await response.json() as T & { message?: string };
  } catch {
    if (response.ok) throw new Error(fallback);
  }
  if (!response.ok) {
    throw new Error(data?.message ?? fallback);
  }
  if (!data) throw new Error(fallback);
  return data;
}

export const Login: React.FC = () => {
  const { signIn, error: sessionError } = useAuth();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const startEnrollment = async () => {
    setBusy(true);
    setError('');
    setMessage('Waiting for Google sign-in...');
    const authWindow = window.open('about:blank', '_blank');
    if (!authWindow) {
      setError('Allow pop-ups to continue Google sign-in');
      setMessage('');
      setBusy(false);
      return;
    }

    try {
      const response = await fetch('/enroll', { method: 'POST' });
      const enrollment = await readJSON<EnrollmentResponse>(response, 'Could not start Google sign-in');

      authWindow.location.href = enrollment.authUrl;

      while (Date.now() < new Date(enrollment.expiresAt).getTime()) {
        await new Promise((resolve) => window.setTimeout(resolve, 2000));
        const statusResponse = await fetch(`/enroll/status?sessionId=${encodeURIComponent(enrollment.sessionId)}`);
        const status = await readJSON<{ status?: string; idToken?: string }>(statusResponse, 'Could not check enrollment status');
        if (status.status === 'APPROVED' && status.idToken) {
          await signIn(status.idToken);
          authWindow.close();
          return;
        }
        if (status.status === 'REVOKED') throw new Error('This account has been revoked. Contact an administrator.');
        setMessage(status.status === 'PENDING' ? 'Waiting for account approval...' : 'Waiting for Google sign-in...');
      }

      throw new Error('Sign-in session expired. Please try again.');
    } catch (reason) {
      authWindow.close();
      setError(reason instanceof TypeError ? 'Could not reach the coordination server.' : reason instanceof Error ? reason.message : 'Sign-in failed');
      setMessage('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="flex min-h-screen flex-1 items-center justify-center bg-[#121214] px-6 text-gray-200">
      <section className="w-full max-w-md border-y border-[#2A2A2D] py-12">
        <div className="mb-8 flex items-center gap-3">
          <ShieldCheck className="text-[#F59E0B]" size={28} />
          <div>
            <h1 className="text-xl font-semibold text-white">GhostWire</h1>
            <p className="mt-1 text-xs font-mono text-gray-500">SECURE ACCOUNT ACCESS</p>
          </div>
        </div>
        <p className="mb-8 text-sm leading-6 text-gray-400">
          Sign in with your approved Google account to view registered devices.
        </p>
        <button
          type="button"
          onClick={startEnrollment}
          disabled={busy}
          className="flex w-full items-center justify-center gap-2 border border-[#F59E0B]/50 bg-[#1C1917] px-4 py-3 text-sm font-medium text-[#F7C56E] transition-colors hover:bg-[#292116] disabled:cursor-wait disabled:opacity-60"
        >
          <ShieldCheck size={17} />
          {busy ? 'Waiting for approval' : 'Continue with Google'}
        </button>
        {message && <p className="mt-4 text-sm text-gray-400" role="status">{message}</p>}
        {sessionError && <p className="mt-4 text-sm text-red-400" role="alert">{sessionError}</p>}
        {error && <p className="mt-4 text-sm text-red-400" role="alert">{error}</p>}
      </section>
    </main>
  );
};
