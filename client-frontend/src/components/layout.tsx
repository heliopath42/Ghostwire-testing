import React from 'react';
import { Routes, Route, useLocation, Link } from 'react-router-dom';
import { Sidebar } from './sidebar';
import { Home } from '../pages/home';
import { Profile } from '../pages/profile';
import { Properties } from '../pages/properties';
import { Login } from '../pages/login';
import { AdminPage } from '../pages/admin';
import { useAuth } from '../auth';

export const Layout: React.FC = () => {
  const { account, loading, signOut } = useAuth();
  const location = useLocation();

  if (loading) {
    return <main className="flex min-h-screen flex-1 items-center justify-center bg-[#121214] text-sm text-gray-500">Loading account...</main>;
  }

  if (!account) return <Login />;
  const adminAllowed = ['ADMIN','SUPERADMIN'].includes(account.user.role?.toUpperCase());
  if (location.pathname.startsWith('/admin') && !adminAllowed) return <main className="flex min-h-screen flex-1 flex-col items-center justify-center bg-[#121214] text-gray-200"><h1 className="text-xl font-semibold">Access denied</h1><p className="mt-2 text-sm text-gray-500">Your account does not have administrator access.</p><Link className="mt-5 border border-[#333] px-4 py-2 text-sm" to="/">Return to your dashboard</Link></main>;

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-[#121214]">
      <Sidebar role={account.user.role} onSignOut={signOut} />
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/profile" element={<Profile />} />
        <Route path="/properties" element={<Properties />} />
        <Route path="/admin/*" element={<AdminPage />} />
        <Route path="*" element={<Home />} />
      </Routes>
    </div>
  );
};
