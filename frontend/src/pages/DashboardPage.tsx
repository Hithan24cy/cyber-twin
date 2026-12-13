import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  BrainCircuit,
  Link2,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Swords,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { DashboardSummary } from '../types';

interface TrafficPoint {
  time: string;
  packet_rate: number;
  connection_frequency: number;
  data_transfer_mb: number;
  server_load_pct: number;
  is_demo: boolean;
}

const SEVERITY_COLORS: Record<string, string> = {
  Low: '#10B981',
  Medium: '#F59E0B',
  High: '#F97316',
  Critical: '#EF4444',
};

export function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [traffic, setTraffic] = useState<TrafficPoint[]>([]);
  const [secScore, setSecScore] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [sumRes, trafRes, scRes] = await Promise.all([
        api.get<DashboardSummary>('/api/dashboard/summary'),
        api.get<{ points: TrafficPoint[] }>('/api/dashboard/traffic?limit=30'),
        api.get<{ overall_score: number }>('/api/security/score'),
      ]);
      setSummary(sumRes);
      setTraffic(trafRes.points);
      setSecScore(scRes.overall_score);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadData();

    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${wsProto}//${window.location.host}/ws/telemetry`);
    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'simulation_tick' || msg.type === 'simulation_completed' || msg.type === 'realtime_os_telemetry') {
          void loadData();
        }
      } catch {
        // ignore parse errors
      }
    };
    return () => ws.close();
  }, []);

  if (loading && !summary) {
    return (
      <div className="flex items-center justify-center h-64 text-sm text-[#A1A1AA]">
        Loading command dashboard telemetry...
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-6 rounded-xl bg-[#1A1D24] border border-[#EF4444]/40 text-sm text-[#FCA5A5]">
        {error}
      </div>
    );
  }

  const kpis = summary?.kpis;
  const riskScore = kpis?.network_risk_score ?? 0;
  const riskColor =
    riskScore >= 80 ? 'text-[#EF4444]' : riskScore >= 60 ? 'text-[#F97316]' : riskScore >= 30 ? 'text-[#F59E0B]' : 'text-[#10B981]';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Security Command Center</h1>
            {summary?.contains_demo_data && (
              <span className="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-semibold bg-[#00F0FF]/10 text-[#00F0FF] border border-[#00F0FF]/30">
                INCLUDES SEEDED DEMO DATA
              </span>
            )}
          </div>
          <p className="text-sm text-[#A1A1AA] mt-1">
            Active Twin: <span className="text-[#F4F4F6] font-medium">{summary?.network_name}</span>
          </p>
        </div>

        <div className="flex items-center gap-3">
          <button
            onClick={() => void loadData()}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-medium text-[#F4F4F6] hover:border-[#00F0FF]/60 transition"
          >
            <RefreshCw className="w-3.5 h-3.5 text-[#00F0FF]" />
            <span>Refresh</span>
          </button>
          <Link
            to="/app/simulations"
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 transition"
          >
            <Swords className="w-3.5 h-3.5" />
            <span>Run Simulation</span>
          </Link>
        </div>
      </div>

      {/* 8 KPI Cards (balanced 4x2 grid) */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
        {[
          { label: 'Virtual Devices', value: kpis?.total_devices ?? 0, icon: Server, accent: 'text-[#F4F4F6]' },
          { label: 'Active Links', value: kpis?.active_connections ?? 0, icon: Link2, accent: 'text-[#F4F4F6]' },
          { label: 'Simulations Done', value: kpis?.simulations_completed ?? 0, icon: Swords, accent: 'text-[#00F0FF]' },
          { label: 'Anomalies', value: kpis?.detected_anomalies ?? 0, icon: BrainCircuit, accent: 'text-[#F59E0B]' },
          { label: 'Critical Threats', value: kpis?.critical_threats ?? 0, icon: ShieldAlert, accent: 'text-[#EF4444]' },
          { label: 'Network Risk', value: `${riskScore}`, icon: AlertTriangle, accent: riskColor },
          { label: 'Defences Passed', value: kpis?.successful_defence_tests ?? 0, icon: ShieldCheck, accent: 'text-[#10B981]' },
          { label: 'Security Score', value: secScore !== null ? `${secScore}/100` : '—', icon: Activity, accent: 'text-[#00F0FF]' },
        ].map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div key={kpi.label} className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium text-[#A1A1AA]">{kpi.label}</span>
                <Icon className="w-3.5 h-3.5 text-[#A1A1AA]" />
              </div>
              <div className={`text-2xl font-bold font-display ${kpi.accent}`}>{kpi.value}</div>
            </div>
          );
        })}
      </div>

      {/* Charts Row 1: Traffic Over Time + Simulations by Category */}
      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-8 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-base font-semibold text-[#F4F4F6]">Network Traffic Over Time</h2>
              <p className="text-xs text-[#A1A1AA]">Packet rate (pkt/s) and virtual server CPU load (%)</p>
            </div>
            <Activity className="w-4 h-4 text-[#00F0FF]" />
          </div>
          <div className="h-64">
            {traffic.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#A1A1AA]">
                No traffic metrics recorded yet.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={traffic}>
                  <defs>
                    <linearGradient id="neonFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#00F0FF" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#00F0FF" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid stroke="#2E3440" strokeDasharray="3 3" />
                  <XAxis dataKey="time" stroke="#A1A1AA" fontSize={11} />
                  <YAxis stroke="#A1A1AA" fontSize={11} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', color: '#F4F4F6', fontSize: 12 }}
                  />
                  <Area type="monotone" dataKey="packet_rate" name="Packet Rate (pkt/s)" stroke="#00F0FF" fill="url(#neonFill)" strokeWidth={2} />
                  <Area type="monotone" dataKey="server_load_pct" name="Server Load (%)" stroke="#F59E0B" fillOpacity={0} strokeWidth={1.8} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="lg:col-span-4 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          <div className="mb-4">
            <h2 className="text-base font-semibold text-[#F4F4F6]">Simulations by Category</h2>
            <p className="text-xs text-[#A1A1AA]">Attack scenarios executed in twin</p>
          </div>
          <div className="h-64">
            {(summary?.charts.simulations_by_category.length ?? 0) === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#A1A1AA]">No simulations yet.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary?.charts.simulations_by_category}>
                  <CartesianGrid stroke="#2E3440" strokeDasharray="3 3" />
                  <XAxis dataKey="category" stroke="#A1A1AA" fontSize={10} />
                  <YAxis stroke="#A1A1AA" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', color: '#F4F4F6', fontSize: 12 }} />
                  <Bar dataKey="count" name="Simulations" fill="#00F0FF" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Charts Row 2: Severity Distribution + Anomaly History + Defence Effectiveness */}
      <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-5">
        <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          <h2 className="text-base font-semibold text-[#F4F4F6]">Threat Severity Distribution</h2>
          <p className="text-xs text-[#A1A1AA] mb-4">Risk bands across detected anomalies</p>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={summary?.charts.severity_distribution ?? []}
                  dataKey="count"
                  nameKey="severity"
                  cx="50%"
                  cy="50%"
                  innerRadius={45}
                  outerRadius={78}
                  paddingAngle={3}
                >
                  {(summary?.charts.severity_distribution ?? []).map((entry) => (
                    <Cell key={entry.severity} fill={SEVERITY_COLORS[entry.severity] || '#00F0FF'} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', color: '#F4F4F6', fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="flex flex-wrap justify-center gap-3 text-xs mt-1">
            {(summary?.charts.severity_distribution ?? []).map((s) => (
              <div key={s.severity} className="flex items-center gap-1.5 text-[#A1A1AA]">
                <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: SEVERITY_COLORS[s.severity] }} />
                <span>{s.severity}: {s.count}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          <h2 className="text-base font-semibold text-[#F4F4F6]">Anomaly Detection History</h2>
          <p className="text-xs text-[#A1A1AA] mb-4">Risk score (0–100) vs ML anomaly score (%)</p>
          <div className="h-60">
            {(summary?.charts.anomaly_history.length ?? 0) === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#A1A1AA]">No anomaly history yet.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={summary?.charts.anomaly_history}>
                  <CartesianGrid stroke="#2E3440" strokeDasharray="3 3" />
                  <XAxis dataKey="time" stroke="#A1A1AA" fontSize={10} />
                  <YAxis stroke="#A1A1AA" fontSize={11} domain={[0, 100]} />
                  <Tooltip contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', color: '#F4F4F6', fontSize: 12 }} />
                  <Line type="monotone" dataKey="risk_score" name="Risk Score" stroke="#EF4444" strokeWidth={2} dot={{ r: 3 }} />
                  <Line type="monotone" dataKey="anomaly_score" name="Anomaly %" stroke="#00F0FF" strokeWidth={2} dot={{ r: 3 }} />
                </LineChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          <h2 className="text-base font-semibold text-[#F4F4F6]">Defence Effectiveness Comparison</h2>
          <p className="text-xs text-[#A1A1AA] mb-4">Risk score before vs after virtual defence</p>
          <div className="h-60">
            {(summary?.charts.defence_comparison.length ?? 0) === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-[#A1A1AA]">Run a defence test to compare.</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary?.charts.defence_comparison}>
                  <CartesianGrid stroke="#2E3440" strokeDasharray="3 3" />
                  <XAxis dataKey="name" stroke="#A1A1AA" fontSize={10} />
                  <YAxis stroke="#A1A1AA" fontSize={11} domain={[0, 100]} />
                  <Tooltip contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', color: '#F4F4F6', fontSize: 12 }} />
                  <Bar dataKey="before_risk" name="Before Risk" fill="#EF4444" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="after_risk" name="After Risk" fill="#00F0FF" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Live Activity Feed & Audit Trail */}
      <div className="grid lg:grid-cols-2 gap-5">
        <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          <h2 className="text-base font-semibold text-[#F4F4F6] mb-4">Live Security Activity Feed</h2>
          <div className="space-y-3 max-h-72 overflow-y-auto pr-1">
            {(summary?.activity_feed.length ?? 0) === 0 ? (
              <p className="text-xs text-[#A1A1AA]">No activity events recorded yet.</p>
            ) : (
              summary?.activity_feed.map((item) => (
                <div key={item.id} className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] flex items-start justify-between gap-3">
                  <div className="space-y-0.5">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-[#F4F4F6]">{item.title}</span>
                      {item.is_demo && (
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#00F0FF]/10 text-[#00F0FF]">
                          DEMO DATA
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-[#A1A1AA]">{item.detail}</p>
                  </div>
                  <span className="text-[11px] font-mono text-[#A1A1AA] shrink-0">
                    {new Date(item.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          <h2 className="text-base font-semibold text-[#F4F4F6] mb-4">Administrator Audit Log</h2>
          <div className="space-y-2.5 max-h-72 overflow-y-auto pr-1">
            {(summary?.audit_trail.length ?? 0) === 0 ? (
              <p className="text-xs text-[#A1A1AA]">No audit records yet.</p>
            ) : (
              summary?.audit_trail.map((log) => (
                <div key={log.id} className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440] flex items-center justify-between gap-3 text-xs">
                  <div className="truncate">
                    <span className="font-mono text-[#00F0FF]">{log.action}</span>
                    {log.details && <span className="text-[#A1A1AA] ml-2">— {log.details}</span>}
                  </div>
                  <span className="font-mono text-[11px] text-[#A1A1AA] shrink-0">
                    {new Date(log.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
