import React, { useState } from 'react';
import { Bell, HelpCircle, Search, Trash2 } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { DashboardDevice, useAuth } from '../auth';

function recentlySeen(device: DashboardDevice): boolean {
  const lastAccess = Date.parse(device.lastAccessAt);
  return Number.isFinite(lastAccess) && Date.now() - lastAccess < 5 * 60 * 1000;
}

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? 'Unknown' : date.toLocaleString();
}

export const Home: React.FC = () => {
  const { account, revokeDevice } = useAuth();
  const navigate = useNavigate();
  const [searchQuery, setSearchQuery] = useState('');
  const [showNotifications, setShowNotifications] = useState(false);
  const [actionError, setActionError] = useState('');
  const devices = account?.devices ?? [];
  const query = searchQuery.trim().toLowerCase();
  const filteredDevices = devices.filter((device) => !query || [
      device.deviceId,
      device.virtualIp,
      device.publicIp ?? '',
      device.userAgent,
    ].some((value) => value.toLowerCase().includes(query)));

  return (
    <div className="relative flex h-screen flex-1 flex-col overflow-hidden bg-[#121214] text-gray-200">
      <header className="z-10 flex h-[88px] w-full items-center justify-between gap-6 p-6">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" size={18} />
          <input
            type="search"
            value={searchQuery}
            onChange={(event) => setSearchQuery(event.target.value)}
            placeholder="Search devices or addresses"
            aria-label="Search devices or addresses"
            className="w-full border border-[#2A2A2D] bg-[#1A1A1C] py-2.5 pl-10 pr-4 text-sm text-[#DDDDDD] placeholder-gray-600 focus:border-[#4A4A4D] focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-2 border-l border-[#2A2A2D] pl-4">
          <div className="relative">
            <button
              type="button"
              title="Notifications"
              aria-label="Notifications"
              onClick={() => setShowNotifications(!showNotifications)}
              className="rounded-md p-2 text-[#DDDDDD] transition-colors hover:bg-[#1C1917] hover:text-white"
            >
              <Bell size={20} />
            </button>
            {showNotifications && (
              <div className="absolute right-0 top-full z-20 mt-2 border border-[#2A2A2D] bg-[#1A1A1C] px-4 py-3 text-xs text-gray-400">
                No new notifications
              </div>
            )}
          </div>
          <button type="button" title="Help" aria-label="Help" className="rounded-md p-2 text-[#DDDDDD] hover:bg-[#1C1917] hover:text-white">
            <HelpCircle size={20} />
          </button>
        </div>
      </header>

      <main className="w-full flex-1 overflow-y-auto px-6 pb-12">
        <div className="mx-auto max-w-5xl pt-6">
          <div className="mb-8 flex items-end justify-between gap-4">
            <div>
              <p className="mb-2 font-mono text-[11px] uppercase tracking-widest text-[#F59E0B]">Device registry</p>
              <h1 className="text-2xl font-semibold text-[#DDDDDD]">Your devices</h1>
            </div>
            <span className="font-mono text-sm text-gray-500">{devices.length} registered</span>
          </div>

          <div className="grid grid-cols-12 gap-4 border-b border-[#2A2A2D] px-4 pb-3 font-mono text-[11px] uppercase tracking-widest text-gray-500">
            <div className="col-span-4">Device</div>
            <div className="col-span-4">Addresses</div>
            <div className="col-span-2">Last activity</div>
            <div className="col-span-2 text-right">Details</div>
          </div>

          {filteredDevices.length > 0 ? (
            <div>
              {filteredDevices.map((device) => {
                const active = recentlySeen(device);
                return (
                  <div key={device.deviceId} className="grid grid-cols-12 items-center gap-4 border-b border-[#1E1E20] px-4 py-5 hover:bg-[#161618]">
                    <div className="col-span-4 flex min-w-0 items-center gap-3">
                      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${active ? 'bg-[#F59E0B]' : 'bg-gray-600'}`} />
                      <span className="truncate font-mono text-sm text-[#DDDDDD]" title={device.deviceId}>{device.deviceId}</span>
                    </div>
                    <div className="col-span-4 flex min-w-0 flex-col gap-1 font-mono text-xs">
                      <span className="text-gray-300">Virtual: {device.virtualIp || 'Not assigned'}</span>
                      <span className="truncate text-gray-500" title={device.publicIp}>Public: {device.publicIp || 'Not reported'}</span>
                    </div>
                    <div className="col-span-2 text-xs text-gray-400">{formatTime(device.lastAccessAt)}</div>
                    <div className="col-span-2 flex justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => navigate(`/properties?deviceId=${encodeURIComponent(device.deviceId)}`)}
                        className="border border-[#2A2A2D] px-3 py-1.5 text-xs text-gray-300 transition-colors hover:bg-[#1E1E20] hover:text-white"
                      >
                        DETAILS
                      </button>
                      <button
                        type="button"
                        aria-label={`Revoke device ${device.deviceId}`}
                        title="Revoke device"
                        onClick={async () => {
                          if (!window.confirm('Revoke this device? It will lose coordination access immediately.')) return;
                          setActionError('');
                          try { await revokeDevice(device.deviceId); }
                          catch (reason) { setActionError(reason instanceof Error ? reason.message : 'Could not revoke this device'); }
                        }}
                        className="border border-red-900/60 px-2 py-1.5 text-red-400 transition-colors hover:bg-red-950/40 hover:text-red-300"
                      >
                        <Trash2 size={14} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="border-b border-[#1E1E20] px-4 py-12 text-center text-sm text-gray-500">
              {devices.length === 0 ? 'No devices are registered to this account.' : 'No devices match this search.'}
            </div>
          )}
          <p className="mt-4 text-xs text-gray-600">This timestamp can reflect sign-in or device activity; it is not proof of an agent check-in or a live WireGuard tunnel.</p>
          {actionError && <p className="mt-3 text-sm text-red-400" role="alert">{actionError}</p>}
        </div>
      </main>
    </div>
  );
};
