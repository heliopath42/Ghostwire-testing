import React, { createContext, useContext, useEffect, useState } from 'react';
import { getDemoPublicKey } from './demoPublicKey';

export type DashboardDevice = {
  deviceId: string;
  virtualIp: string;
  publicIp?: string;
  firstAccessAt: string;
  lastAccessAt: string;
  userAgent: string;
};

export type DashboardAccount = {
  user: { name: string; email: string; role: string };
  devices: DashboardDevice[];
};

type AuthContextValue = {
  account: DashboardAccount | null;
  loading: boolean;
  error: string | null;
  signIn: (googleIDToken: string) => Promise<void>;
  revokeDevice: (deviceId: string) => Promise<void>;
  signOut: () => void;
};

const AuthContext = createContext<AuthContextValue | null>(null);
const ACCESS_TOKEN_KEY = 'ghostwire-access-token';
const REFRESH_TOKEN_KEY = 'ghostwire-refresh-token';
const DEVICE_ID_KEY = 'ghostwire-device-id';

// The device ID is only a registration lookup hint. The API verifies that it
// belongs to the Google-authenticated user before reusing it.
function storedDeviceId(): string | null {
  const saved = localStorage.getItem(DEVICE_ID_KEY);
  if (saved) return saved;
  const legacy = sessionStorage.getItem(DEVICE_ID_KEY);
  if (legacy) localStorage.setItem(DEVICE_ID_KEY, legacy);
  return legacy;
}

type RegisterResponse = {
  deviceId: string;
  virtualIp: string;
  accessToken: string;
  refreshToken: string;
  allowList: string[];
};

class APIError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

async function responseData<T>(response: Response, fallback: string): Promise<T> {
  let data: { message?: string } & Record<string, unknown> = {};
  try {
    data = await response.json();
  } catch {
    // Error responses may be plain text; do not surface their body.
  }
  if (!response.ok) {
    throw new APIError(typeof data.message === 'string' ? data.message : fallback, response.status);
  }
  return data as T;
}

async function registerDevice(googleIDToken: string): Promise<RegisterResponse> {
  const deviceId = storedDeviceId();
  const register = (reuseDevice: boolean) => fetch('/api/v1/register', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      idToken: googleIDToken,
      publicKey: getDemoPublicKey(),
      isHealthy: true,
      ...(reuseDevice && deviceId ? { deviceId } : {}),
    }),
  });
  let response = await register(true);
  // A browser may have switched Google accounts since its last sign-in. The
  // server rejects cross-owner reuse; retry as a new browser demo device.
  if (response.status === 403 && deviceId) {
    localStorage.removeItem(DEVICE_ID_KEY);
    sessionStorage.removeItem(DEVICE_ID_KEY);
    response = await register(false);
  }
  const registration = await responseData<RegisterResponse>(response, 'Device registration failed');
  if (!registration.accessToken || !registration.refreshToken) {
    throw new Error('Registration response did not include device credentials');
  }
  return registration;
}

async function fetchAccount(token: string): Promise<DashboardAccount> {
  const response = await fetch('/api/v1/me', {
    headers: { Authorization: `Bearer ${token}` },
  });
  return responseData<DashboardAccount>(response, 'Unable to load your Ghostwire account');
}

async function renewSession(): Promise<string> {
  const deviceId = storedDeviceId();
  const refreshToken = sessionStorage.getItem(REFRESH_TOKEN_KEY);
  if (!deviceId || !refreshToken) throw new Error('Sign in again to renew your session');
  const response = await fetch('/api/v1/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ deviceId, refreshToken, isHealthy: true }),
  });
  const tokens = await responseData<{ accessToken: string; refreshToken: string }>(response, 'Session renewal failed');
  sessionStorage.setItem(ACCESS_TOKEN_KEY, tokens.accessToken);
  sessionStorage.setItem(REFRESH_TOKEN_KEY, tokens.refreshToken);
  return tokens.accessToken;
}

export async function ghostwireFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  let token = sessionStorage.getItem(ACCESS_TOKEN_KEY);
  if (!token) throw new Error('Sign in to continue');
  const send = (accessToken: string) => {
    const headers = new Headers(init.headers);
    headers.set('Authorization', `Bearer ${accessToken}`);
    return fetch(input, { ...init, headers });
  };
  let response = await send(token);
  if (response.status === 401) {
    token = await renewSession();
    response = await send(token);
  }
  return response;
}

export const AuthProvider: React.FC<React.PropsWithChildren> = ({ children }) => {
  const [account, setAccount] = useState<DashboardAccount | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    sessionStorage.removeItem('ghostwire-id-token');
    const token = sessionStorage.getItem(ACCESS_TOKEN_KEY);
    if (!token) {
      setLoading(false);
      return;
    }

    fetchAccount(token)
      .catch(async (reason: unknown) => {
        if (reason instanceof APIError && reason.status === 401 && storedDeviceId()) {
          return fetchAccount(await renewSession());
        }
        throw reason;
      })
      .then(setAccount)
      .catch((reason: unknown) => {
        if (reason instanceof APIError && (reason.status === 401 || reason.status === 403)) {
          sessionStorage.removeItem(ACCESS_TOKEN_KEY);
          sessionStorage.removeItem(REFRESH_TOKEN_KEY);
          // Keep the non-secret device lookup hint for Google re-auth. The
          // registration endpoint verifies ownership before it can reuse it;
          // deleting it here made an expired browser session look like a new
          // device on the next sign-in.
          setError('Your session is no longer valid. Please sign in again.');
        } else {
          setError('Unable to load your account. Check the server connection and try again.');
        }
      })
      .finally(() => setLoading(false));
  }, []);

  const signIn = async (googleIDToken: string) => {
    setError(null);
    sessionStorage.removeItem('ghostwire-id-token');
    const registration = await registerDevice(googleIDToken);
    sessionStorage.setItem(ACCESS_TOKEN_KEY, registration.accessToken);
    sessionStorage.setItem(REFRESH_TOKEN_KEY, registration.refreshToken);
    localStorage.setItem(DEVICE_ID_KEY, registration.deviceId);
    sessionStorage.removeItem(DEVICE_ID_KEY);
    try {
      const nextAccount = await fetchAccount(registration.accessToken);
      setAccount(nextAccount);
    } catch (reason) {
      if (reason instanceof APIError && (reason.status === 401 || reason.status === 403)) {
        sessionStorage.removeItem(ACCESS_TOKEN_KEY);
        sessionStorage.removeItem(REFRESH_TOKEN_KEY);
      }
      throw reason;
    }
  };

  const signOut = () => {
    sessionStorage.removeItem(ACCESS_TOKEN_KEY);
    sessionStorage.removeItem(REFRESH_TOKEN_KEY);
    sessionStorage.removeItem('ghostwire-id-token');
    setAccount(null);
    setError(null);
  };

  const revokeDevice = async (deviceId: string) => {
    let token = sessionStorage.getItem(ACCESS_TOKEN_KEY);
    if (!token) throw new Error('Sign in again to manage devices');
    const send = (accessToken: string) => fetch(`/api/v1/devices/${encodeURIComponent(deviceId)}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    let response = await send(token);
    if (response.status === 401) {
      token = await renewSession();
      response = await send(token);
    }
    if (!response.ok) throw new Error('Could not revoke this device');
    if (deviceId === storedDeviceId()) {
      localStorage.removeItem(DEVICE_ID_KEY);
      signOut();
      return;
    }
    setAccount(await fetchAccount(token));
  };

  return (
    <AuthContext.Provider value={{ account, loading, error, signIn, signOut, revokeDevice }}>
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used within AuthProvider');
  return context;
}
