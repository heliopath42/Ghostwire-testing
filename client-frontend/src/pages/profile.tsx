import React from 'react';
import { ArrowLeft, Monitor, ShieldCheck, User } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../auth';

export const Profile: React.FC = () => {
  const navigate = useNavigate();
  const { account } = useAuth();
  if (!account) return null;

  return (
    <div className="relative flex h-screen flex-1 flex-col overflow-y-auto bg-[#121214] text-gray-200">
      <header className="flex h-[88px] w-full items-center p-6">
        <button onClick={() => navigate('/')} className="flex items-center gap-2 text-sm font-medium text-gray-500 transition-colors hover:text-white">
          <ArrowLeft size={18} />
          Back to Dashboard
        </button>
      </header>
      <main className="mx-auto w-full max-w-3xl px-6 pb-24">
        <div className="mb-12 flex items-center gap-5 px-2">
          <div className="flex h-16 w-16 shrink-0 items-center justify-center border border-[#F59E0B]/30 bg-[#F59E0B]/10">
            <User size={28} className="text-[#F59E0B]" />
          </div>
          <div className="min-w-0">
            <h1 className="truncate text-2xl font-semibold text-[#DDDDDD]">{account.user.name || account.user.email}</h1>
            <p className="mt-1 truncate font-mono text-sm text-gray-500">{account.user.email}</p>
          </div>
        </div>

        <section className="mb-12">
          <h2 className="mb-4 px-2 font-mono text-[11px] uppercase tracking-widest text-gray-500">Account</h2>
          <div className="border-t border-[#1E1E20]">
            <div className="grid grid-cols-12 gap-4 border-b border-[#1E1E20] px-2 py-5">
              <span className="col-span-4 text-sm text-gray-500">Name</span>
              <span className="col-span-8 break-words text-sm text-[#DDDDDD]">{account.user.name || 'Not set'}</span>
            </div>
            <div className="grid grid-cols-12 gap-4 border-b border-[#1E1E20] px-2 py-5">
              <span className="col-span-4 text-sm text-gray-500">Google account</span>
              <span className="col-span-8 break-all font-mono text-sm text-[#DDDDDD]">{account.user.email}</span>
            </div>
          </div>
        </section>

        <section>
          <h2 className="mb-4 px-2 font-mono text-[11px] uppercase tracking-widest text-gray-500">Registered devices</h2>
          <div className="border-t border-[#1E1E20]">
            {account.devices.length ? account.devices.map((device) => (
              <div key={device.deviceId} className="flex items-start gap-4 border-b border-[#1E1E20] px-2 py-5">
                <Monitor size={17} className="mt-0.5 shrink-0 text-gray-500" />
                <div className="min-w-0 flex-1">
                  <p className="break-all font-mono text-sm text-[#DDDDDD]">{device.deviceId}</p>
                  <p className="mt-1 truncate text-xs text-gray-500">{device.userAgent || 'Agent details not recorded'}</p>
                </div>
                <ShieldCheck size={17} className="shrink-0 text-[#F59E0B]" aria-label="Registered" />
              </div>
            )) : (
              <p className="border-b border-[#1E1E20] px-2 py-6 text-sm text-gray-500">No devices registered.</p>
            )}
          </div>
        </section>
      </main>
    </div>
  );
};