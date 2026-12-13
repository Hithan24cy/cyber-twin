import { useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import {
  Activity,
  BadgeCheck,
  BrainCircuit,
  FileSearch,
  FileText,
  History,
  LayoutDashboard,
  LockKeyhole,
  LogOut,
  Menu,
  Network,
  Radar,
  Radio,
  ScanSearch,
  Settings,
  ShieldAlert,
  ShieldCheck,
  ShieldPlus,
  Swords,
  Wrench,
  X,
} from 'lucide-react';
import { CyberTwinLogo } from '../components/CyberTwinLogo';
import { useAuth } from '../hooks/useAuth';

const CORE_NAV_ITEMS = [
  { to: '/app/dashboard', label: 'Command Dashboard', icon: LayoutDashboard },
  { to: '/app/builder', label: 'Adaptive Network Builder', icon: Network },
  { to: '/app/topology', label: 'Digital Twin Network', icon: Network },
  { to: '/app/simulations', label: 'Attack Simulation Lab', icon: Swords },
  { to: '/app/ai-engine', label: 'AI Threat Engine', icon: BrainCircuit },
  { to: '/app/defence', label: 'Defence Validation', icon: ShieldCheck },
  { to: '/app/threats', label: 'Threat Intelligence', icon: ShieldAlert },
  { to: '/app/reports', label: 'Twin Reports', icon: FileText },
  { to: '/app/settings', label: 'Settings', icon: Settings },
];

const AUTONOMOUS_NAV_ITEMS = [
  { to: '/app/security/overview', label: 'Security Overview', icon: ShieldPlus },
  { to: '/app/security/vulnerabilities', label: 'Vulnerability Scanner', icon: ScanSearch },
  { to: '/app/security/malware', label: 'Malware Scanner', icon: FileSearch },
  { to: '/app/security/monitor', label: 'Threat Monitor', icon: Radar },
  { to: '/app/security/ai-risk', label: 'AI Risk Analysis', icon: BrainCircuit },
  { to: '/app/security/auto-fix', label: 'Auto Fix Center', icon: Wrench },
  { to: '/app/security/hardening', label: 'Security Hardening', icon: LockKeyhole },
  { to: '/app/security/verification', label: 'Security Verification', icon: BadgeCheck },
  { to: '/app/security/history', label: 'Security History', icon: History },
  { to: '/app/security/reports', label: 'Security Reports', icon: FileText },
];

export function DashboardLayout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = () => {
    logout();
    navigate('/login');
  };

  return (
    <div className="min-h-screen bg-[#0F1115] text-[#F4F4F6] flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col lg:fixed lg:inset-y-0 bg-[#1A1D24] border-r border-[#2E3440]">
        <div className="h-16 px-5 flex items-center border-b border-[#2E3440]">
          <NavLink to="/" className="hover:opacity-90 transition">
            <CyberTwinLogo size={32} />
          </NavLink>
        </div>

        <nav className="flex-1 px-3 py-4 space-y-4 overflow-y-auto">
          <div className="space-y-1">
            <div className="px-3 pb-1 text-[10px] font-mono uppercase tracking-widest text-[#A1A1AA]">
              Digital Twin Core
            </div>
            {CORE_NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `flex items-center gap-3 px-3.5 py-2 rounded-lg text-xs font-medium transition-colors border ${
                      isActive
                        ? 'bg-[#00F0FF]/10 text-[#00F0FF] border-[#00F0FF]/40'
                        : 'text-[#A1A1AA] border-transparent hover:text-[#F4F4F6] hover:bg-[#0F1115]/60'
                    }`
                  }
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
          </div>

          <div className="space-y-1 pt-2 border-t border-[#2E3440]">
            <div className="px-3 pb-1 text-[10px] font-mono uppercase tracking-widest text-[#00F0FF]">
              Autonomous Security
            </div>
            {AUTONOMOUS_NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    `flex items-center gap-3 px-3.5 py-2 rounded-lg text-xs font-medium transition-colors border ${
                      isActive
                        ? 'bg-[#00F0FF]/10 text-[#00F0FF] border-[#00F0FF]/40'
                        : 'text-[#A1A1AA] border-transparent hover:text-[#F4F4F6] hover:bg-[#0F1115]/60'
                    }`
                  }
                >
                  <Icon className="w-4 h-4 shrink-0" />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
          </div>
        </nav>

        <div className="p-4 border-t border-[#2E3440] space-y-3">
          <div className="px-3 py-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
            <div className="text-xs font-medium text-[#F4F4F6] truncate">{user?.full_name}</div>
            <div className="text-[11px] text-[#A1A1AA] truncate">{user?.email}</div>
          </div>
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-[#A1A1AA] border border-[#2E3440] hover:text-[#EF4444] hover:border-[#EF4444]/40 transition"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileOpen(false)} />
          <aside className="relative w-68 max-w-xs bg-[#1A1D24] border-r border-[#2E3440] flex flex-col z-10">
            <div className="h-16 px-4 flex items-center justify-between border-b border-[#2E3440]">
              <CyberTwinLogo size={30} />
              <button onClick={() => setMobileOpen(false)} className="p-1.5 text-[#A1A1AA] hover:text-[#F4F4F6]">
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav className="flex-1 p-3 space-y-1 overflow-y-auto">
              {[...CORE_NAV_ITEMS, ...AUTONOMOUS_NAV_ITEMS].map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={() => setMobileOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-3 px-3.5 py-2 rounded-lg text-xs font-medium border ${
                        isActive
                          ? 'bg-[#00F0FF]/10 text-[#00F0FF] border-[#00F0FF]/40'
                          : 'text-[#A1A1AA] border-transparent hover:text-[#F4F4F6]'
                      }`
                    }
                  >
                    <Icon className="w-4 h-4" />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </nav>
            <div className="p-4 border-t border-[#2E3440]">
              <button
                onClick={handleLogout}
                className="w-full flex items-center justify-center gap-2 px-3 py-2 rounded-lg text-xs font-medium text-[#A1A1AA] border border-[#2E3440] hover:text-[#EF4444]"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Sign Out</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 lg:pl-64 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 h-16 bg-[#0F1115]/90 backdrop-blur-md border-b border-[#2E3440] px-4 sm:px-8 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-lg border border-[#2E3440] text-[#A1A1AA] hover:text-[#F4F4F6]"
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="hidden sm:flex items-center gap-2 text-xs text-[#A1A1AA] font-mono">
              <Radio className="w-3.5 h-3.5 text-[#00F0FF]" />
              <span>ISOLATED VIRTUAL TWIN ENVIRONMENT</span>
              <span className="text-[#2E3440]">|</span>
              <span>RFC 5737 / PRIVATE LAB ONLY</span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-[#1A1D24] border border-[#2E3440] text-xs">
              <Activity className="w-3.5 h-3.5 text-[#00F0FF]" />
              <span className="text-[#F4F4F6] font-medium">Sandbox Active</span>
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
