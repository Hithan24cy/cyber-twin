import { useEffect, useState } from 'react';
import { CheckCircle2, Database, Cpu, Shield, UserCheck } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { api } from '../services/api';

interface SystemInfo {
  application: string;
  environment: string;
  database_backend: string;
  database_connected: boolean;
  isolation_policy: string;
  counts: { devices: number; simulations: number };
}

export function SettingsPage() {
  const { user, refreshUser } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [themePref, setThemePref] = useState<'dark-neon' | 'midnight-slate'>(
    (user?.theme_preference as 'dark-neon' | 'midnight-slate') || 'dark-neon'
  );
  const [notifications, setNotifications] = useState(user?.notifications_enabled ?? true);
  const [sysInfo, setSysInfo] = useState<SystemInfo | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    void api.get<SystemInfo>('/api/dashboard/system-info').then(setSysInfo).catch(() => {});
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavedMsg(null);
    await api.put('/api/auth/settings', {
      full_name: fullName,
      theme_preference: themePref,
      notifications_enabled: notifications,
    });
    await refreshUser();
    setSavedMsg('Administrator preferences saved.');
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Platform Settings</h1>
        <p className="text-sm text-[#A1A1AA] mt-1">
          Administrator profile, simulation safety boundaries, AI model status, and database connectivity.
        </p>
      </div>

      {savedMsg && (
        <div className="p-3 rounded-lg bg-[#00F0FF]/10 border border-[#00F0FF]/40 text-xs text-[#00F0FF] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4" />
          <span>{savedMsg}</span>
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-5">
        <form onSubmit={handleSave} className="lg:col-span-6 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-[#F4F4F6]">
            <UserCheck className="w-4 h-4 text-[#00F0FF]" />
            <span>Administrator Profile & Preferences</span>
          </div>

          <div>
            <label className="block text-xs text-[#A1A1AA] mb-1">Full Name</label>
            <input
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
            />
          </div>

          <div>
            <label className="block text-xs text-[#A1A1AA] mb-1">Account Email</label>
            <input
              value={user?.email || ''}
              disabled
              className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#A1A1AA]"
            />
          </div>

          <div>
            <label className="block text-xs text-[#A1A1AA] mb-1">Theme Mode</label>
            <select
              value={themePref}
              onChange={(e) => setThemePref(e.target.value as 'dark-neon' | 'midnight-slate')}
              className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
            >
              <option value="dark-neon">Deep Charcoal (#0F1115) & Cyber Cyan (#00F0FF)</option>
              <option value="midnight-slate">Midnight Slate High Contrast</option>
            </select>
          </div>

          <label className="flex items-center gap-2 text-xs text-[#A1A1AA]">
            <input
              type="checkbox"
              checked={notifications}
              onChange={(e) => setNotifications(e.target.checked)}
              className="accent-[#00F0FF]"
            />
            <span>Enable real-time critical threat notifications</span>
          </label>

          <button
            type="submit"
            className="px-5 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
          >
            Save Preferences
          </button>
        </form>

        <div className="lg:col-span-6 space-y-5">
          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3 text-xs">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#F4F4F6]">
              <Database className="w-4 h-4 text-[#00F0FF]" />
              <span>Database & Environment Status</span>
            </div>
            <div className="p-3 rounded bg-[#0F1115] border border-[#2E3440] flex justify-between">
              <span className="text-[#A1A1AA]">Backend Engine</span>
              <span className="font-mono text-[#F4F4F6]">{sysInfo?.database_backend || 'SQLite'}</span>
            </div>
            <div className="p-3 rounded bg-[#0F1115] border border-[#2E3440] flex justify-between">
              <span className="text-[#A1A1AA]">Connection Health</span>
              <span className="font-mono text-[#10B981]">
                {sysInfo?.database_connected ? 'CONNECTED' : 'CHECKING'}
              </span>
            </div>
            <div className="p-3 rounded bg-[#0F1115] border border-[#2E3440] flex justify-between">
              <span className="text-[#A1A1AA]">Stored Virtual Devices</span>
              <span className="font-mono text-[#00F0FF]">{sysInfo?.counts.devices ?? 0}</span>
            </div>
          </div>

          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3 text-xs">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#F4F4F6]">
              <Shield className="w-4 h-4 text-[#00F0FF]" />
              <span>Simulation Isolation & AI Models</span>
            </div>
            <p className="text-[#A1A1AA] leading-relaxed">
              {sysInfo?.isolation_policy ||
                'All virtual devices and simulated traffic are strictly confined to RFC 5737 / RFC 1918 lab ranges.'}
            </p>
            <div className="p-3 rounded bg-[#0F1115] border border-[#2E3440] flex items-center justify-between">
              <span className="text-[#A1A1AA] flex items-center gap-1.5">
                <Cpu className="w-3.5 h-3.5 text-[#00F0FF]" />
                ML Pipeline
              </span>
              <span className="font-mono text-[#F4F4F6]">Isolation Forest + Random Forest</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
