import React from 'react';
import { ArrowLeft } from 'lucide-react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useAuth } from '../auth';

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unknown' : date.toLocaleString();
}

export const Properties: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { account } = useAuth();
  if (!account) return null;

  const requestedDeviceId = searchParams.get('deviceId');
  const device = account.devices.find((item) => item.deviceId === requestedDeviceId) ?? account.devices[0];
  const properties = device ? [
    { label: 'Device ID', value: device.deviceId, mono: true },
    { label: 'Ghostwire IP address', value: device.virtualIp || 'Not assigned', mono: true },
    { label: 'Public address', value: device.publicIp || 'Not reported', mono: true },
    { label: 'User agent', value: device.userAgent || 'Not recorded', mono: false },
    { label: 'Registered on', value: formatTime(device.firstAccessAt), mono: false },
    { label: 'Last activity', value: formatTime(device.lastAccessAt), mono: false },
  ] : [];

  return (
    <div className="relative flex h-screen flex-1 flex-col overflow-y-auto bg-[#121214] text-gray-200">
      <header className="flex h-[88px] w-full items-center p-6">
        <button onClick={() => navigate('/')} className="flex items-center gap-2 text-sm font-medium text-gray-500 transition-colors hover:text-white">
          <ArrowLeft size={18} />
          Back to Dashboard
        </button>
      </header>
      <main className="mx-auto w-full max-w-3xl px-6 pb-24">
        <div className="mb-10 px-2">
          <p className="mb-2 font-mono text-[11px] uppercase tracking-widest text-[#F59E0B]">Device properties</p>
          <h1 className="break-all text-2xl font-semibold text-[#DDDDDD]">{device?.deviceId ?? 'No registered device'}</h1>
          <p className="mt-2 text-sm text-gray-500">Account: {account.user.name || account.user.email}</p>
        </div>
        {device ? (
          <section className="border-t border-[#1E1E20]">
            {properties.map((property) => (
              <div key={property.label} className="grid grid-cols-12 gap-4 border-b border-[#1E1E20] px-2 py-4 hover:bg-[#161618]">
                <div className="col-span-4 text-sm font-medium text-gray-500">{property.label}</div>
                <div className={`col-span-8 break-words text-right text-sm text-[#DDDDDD] ${property.mono ? 'font-mono' : ''}`}>{property.value}</div>
              </div>
            ))}
          </section>
        ) : (
          <p className="border-y border-[#1E1E20] px-2 py-8 text-sm text-gray-500">Register a device to see its properties.</p>
        )}
      </main>
    </div>
  );
};
