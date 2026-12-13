import { useEffect, useState } from 'react';
import { Pause, Play, Shield, Square, Swords, Terminal } from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { SimulationSession, VirtualNetworkDetail } from '../types';

const SCENARIOS = [
  {
    id: 'brute_force',
    title: 'Brute-Force Login Simulation',
    desc: 'Simulates repeated failed login attempts & tracks anomalous authentication bursts.',
  },
  {
    id: 'port_scan',
    title: 'Port Scanning Simulation',
    desc: 'Simulates virtual TCP/UDP port sweeps against target host services.',
  },
  {
    id: 'ddos_traffic',
    title: 'DDoS-Like Traffic Simulation',
    desc: 'Generates high-rate synthetic packet bursts to test virtual server saturation.',
  },
  {
    id: 'data_exfiltration',
    title: 'Suspicious Data Transfer Simulation',
    desc: 'Simulates abnormal outbound payload transfers toward external test-net hosts.',
  },
] as const;

const DEFENCE_OPTIONS = [
  { id: 'rate_limiting', label: 'Rate Limiting' },
  { id: 'firewall_filtering', label: 'Firewall Filtering' },
  { id: 'account_lockout', label: 'Account Lockout' },
  { id: 'traffic_filtering', label: 'Traffic Filtering' },
];

export function AttackSimulatorPage() {
  const [network, setNetwork] = useState<VirtualNetworkDetail | null>(null);
  const [simulations, setSimulations] = useState<SimulationSession[]>([]);
  const [activeSim, setActiveSim] = useState<SimulationSession | null>(null);
  const [liveSeries, setLiveSeries] = useState<Array<{ tick: string; packet_rate: number; risk_score: number; server_load: number }>>([]);
  const [liveLogs, setLiveLogs] = useState<Array<{ tick: number; message: string; severity: string }>>([]);

  const [attackType, setAttackType] = useState<SimulationSession['attack_type']>('ddos_traffic');
  const [targetDeviceId, setTargetDeviceId] = useState<number>(0);
  const [intensity, setIntensity] = useState<SimulationSession['intensity']>('high');
  const [duration, setDuration] = useState<number>(10);
  const [selectedDefences, setSelectedDefences] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadInitial = async () => {
    try {
      const [net, sims] = await Promise.all([
        api.get<VirtualNetworkDetail>('/api/network'),
        api.get<SimulationSession[]>('/api/simulations'),
      ]);
      setNetwork(net);
      setSimulations(sims);
      if (net.devices.length > 0 && targetDeviceId === 0) {
        const webOrFirst = net.devices.find((d) => d.device_type === 'web_server') || net.devices[0];
        setTargetDeviceId(webOrFirst.id);
      }
      if (sims.length > 0 && !activeSim) {
        setActiveSim(sims[0]);
        setLiveLogs((sims[0].logs || []).map((l) => ({ tick: l.tick, message: l.message, severity: l.severity })));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load simulator.');
    }
  };

  useEffect(() => {
    void loadInitial();

    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${wsProto}//${window.location.host}/ws/telemetry`);
    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'simulation_tick') {
          setActiveSim((prev) =>
            prev && prev.id === msg.simulation_id
              ? {
                  ...prev,
                  status: msg.status,
                  progress_pct: msg.progress_pct,
                  total_requests: msg.total_requests,
                  blocked_requests: msg.blocked_requests,
                  avg_risk_score: msg.risk_score,
                }
              : prev
          );
          setLiveSeries((prev) => [
            ...prev.slice(-24),
            {
              tick: `T${msg.tick}`,
              packet_rate: msg.packet_rate,
              risk_score: msg.risk_score,
              server_load: msg.server_load_pct,
            },
          ]);
          if (msg.log_entry) {
            setLiveLogs((prev) => [...prev.slice(-40), msg.log_entry]);
          }
        } else if (msg.type === 'simulation_completed' || msg.type === 'simulation_stopped') {
          void api.get<SimulationSession[]>('/api/simulations').then((list) => {
            setSimulations(list);
            const updated = list.find((s) => s.id === msg.simulation_id);
            if (updated) setActiveSim(updated);
          });
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggleDefence = (id: string) => {
    setSelectedDefences((prev) => (prev.includes(id) ? prev.filter((d) => d !== id) : [...prev, id]));
  };

  const handleStart = async () => {
    if (!network || !targetDeviceId) return;
    setError(null);
    setBusy(true);
    setLiveSeries([]);
    setLiveLogs([]);
    try {
      const sim = await api.post<SimulationSession>('/api/simulations/start', {
        network_id: network.id,
        target_device_id: targetDeviceId,
        attack_type: attackType,
        intensity,
        duration_seconds: duration,
        active_defences: selectedDefences,
      });
      setActiveSim(sim);
      setSimulations((prev) => [sim, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not start simulation.');
    } finally {
      setBusy(false);
    }
  };

  const handlePauseOrResume = async () => {
    if (!activeSim) return;
    try {
      const endpoint =
        activeSim.status === 'paused'
          ? `/api/simulations/${activeSim.id}/resume`
          : `/api/simulations/${activeSim.id}/pause`;
      const updated = await api.post<SimulationSession>(endpoint);
      setActiveSim(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed.');
    }
  };

  const handleStop = async () => {
    if (!activeSim) return;
    try {
      const updated = await api.post<SimulationSession>(`/api/simulations/${activeSim.id}/stop`);
      setActiveSim(updated);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Stop failed.');
    }
  };

  const isRunning = activeSim?.status === 'running' || activeSim?.status === 'paused';

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Attack Simulation Lab</h1>
        <p className="text-sm text-[#A1A1AA] mt-1">
          Execute controlled virtual attack simulations strictly inside the isolated digital twin.
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5]">
          {error}
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-5">
        {/* Left Config Panel */}
        <div className="lg:col-span-5 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-5">
          <div>
            <label className="block text-xs font-semibold text-[#F4F4F6] mb-2">1. Select Attack Scenario</label>
            <div className="grid grid-cols-1 gap-2.5">
              {SCENARIOS.map((sc) => (
                <button
                  key={sc.id}
                  type="button"
                  onClick={() => setAttackType(sc.id)}
                  className={`text-left p-3 rounded-lg border transition ${
                    attackType === sc.id
                      ? 'bg-[#00F0FF]/10 border-[#00F0FF] text-[#F4F4F6]'
                      : 'bg-[#0F1115] border-[#2E3440] text-[#A1A1AA] hover:border-[#00F0FF]/40'
                  }`}
                >
                  <div className="text-xs font-semibold text-[#F4F4F6]">{sc.title}</div>
                  <div className="text-[11px] text-[#A1A1AA] mt-0.5">{sc.desc}</div>
                </button>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">2. Target Virtual Device</label>
              <select
                value={targetDeviceId}
                onChange={(e) => setTargetDeviceId(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
              >
                {network?.devices.map((d) => (
                  <option key={d.id} value={d.id}>{d.name} ({d.ip_address})</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">3. Intensity</label>
              <select
                value={intensity}
                onChange={(e) => setIntensity(e.target.value as SimulationSession['intensity'])}
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
          </div>

          <div>
            <div className="flex justify-between text-xs mb-1">
              <span className="text-[#A1A1AA]">4. Duration</span>
              <span className="font-mono text-[#00F0FF]">{duration}s</span>
            </div>
            <input
              type="range"
              min={5}
              max={30}
              value={duration}
              onChange={(e) => setDuration(Number(e.target.value))}
              className="w-full accent-[#00F0FF]"
            />
          </div>

          <div>
            <label className="block text-xs text-[#A1A1AA] mb-1.5">Optional Pre-Enabled Defences</label>
            <div className="flex flex-wrap gap-2">
              {DEFENCE_OPTIONS.map((def) => {
                const active = selectedDefences.includes(def.id);
                return (
                  <button
                    key={def.id}
                    type="button"
                    onClick={() => toggleDefence(def.id)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-[11px] border transition ${
                      active
                        ? 'bg-[#00F0FF]/15 border-[#00F0FF] text-[#00F0FF]'
                        : 'bg-[#0F1115] border-[#2E3440] text-[#A1A1AA]'
                    }`}
                  >
                    <Shield className="w-3 h-3" />
                    <span>{def.label}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center gap-2.5 pt-2">
            <button
              type="button"
              disabled={busy || isRunning}
              onClick={() => void handleStart()}
              className="flex-1 inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
            >
              <Swords className="w-3.5 h-3.5" />
              <span>Start Simulation</span>
            </button>

            <button
              type="button"
              disabled={!isRunning}
              onClick={() => void handlePauseOrResume()}
              className="px-3.5 py-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6] disabled:opacity-40 hover:border-[#00F0FF]/60"
            >
              {activeSim?.status === 'paused' ? <Play className="w-4 h-4 text-[#00F0FF]" /> : <Pause className="w-4 h-4 text-[#F59E0B]" />}
            </button>

            <button
              type="button"
              disabled={!isRunning}
              onClick={() => void handleStop()}
              className="px-3.5 py-2.5 rounded-lg bg-[#0F1115] border border-[#EF4444]/40 text-xs text-[#EF4444] disabled:opacity-40 hover:bg-[#EF4444]/10"
            >
              <Square className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Right Live Telemetry & Logs */}
        <div className="lg:col-span-7 space-y-5">
          {/* Progress & Summary */}
          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-[11px] font-mono text-[#00F0FF]">
                  {activeSim ? `${activeSim.session_uid} · ${activeSim.status.toUpperCase()}` : 'READY'}
                </div>
                <h2 className="text-base font-semibold text-[#F4F4F6]">
                  {activeSim ? activeSim.attack_name : 'Select a scenario and press Start Simulation'}
                </h2>
              </div>
              <div className="text-right font-mono">
                <div className="text-lg font-bold text-[#00F0FF]">{activeSim?.progress_pct.toFixed(0) ?? 0}%</div>
                <div className="text-[11px] text-[#A1A1AA]">Progress</div>
              </div>
            </div>

            <div className="w-full h-2 rounded-full bg-[#0F1115] overflow-hidden border border-[#2E3440]">
              <div
                className="h-full bg-[#00F0FF] transition-all duration-300"
                style={{ width: `${activeSim?.progress_pct ?? 0}%` }}
              />
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                <div className="text-[#A1A1AA]">Total Requests</div>
                <div className="text-base font-bold font-mono text-[#F4F4F6]">{activeSim?.total_requests ?? 0}</div>
              </div>
              <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                <div className="text-[#A1A1AA]">Blocked</div>
                <div className="text-base font-bold font-mono text-[#00F0FF]">{activeSim?.blocked_requests ?? 0}</div>
              </div>
              <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                <div className="text-[#A1A1AA]">Peak Packet Rate</div>
                <div className="text-base font-bold font-mono text-[#F4F4F6]">
                  {(activeSim?.peak_packet_rate ?? 0).toFixed(0)}/s
                </div>
              </div>
              <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                <div className="text-[#A1A1AA]">Avg Risk Score</div>
                <div className="text-base font-bold font-mono text-[#EF4444]">
                  {(activeSim?.avg_risk_score ?? 0).toFixed(1)}
                </div>
              </div>
            </div>
          </div>

          {/* Live Telemetry Chart */}
          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
            <h3 className="text-sm font-semibold text-[#F4F4F6] mb-3">Real-Time Simulation Telemetry</h3>
            <div className="h-44">
              {liveSeries.length === 0 ? (
                <div className="h-full flex items-center justify-center text-xs text-[#A1A1AA]">
                  Live telemetry stream activates when a simulation runs.
                </div>
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={liveSeries}>
                    <CartesianGrid stroke="#2E3440" strokeDasharray="3 3" />
                    <XAxis dataKey="tick" stroke="#A1A1AA" fontSize={10} />
                    <YAxis stroke="#A1A1AA" fontSize={10} />
                    <Tooltip contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', fontSize: 12 }} />
                    <Line type="monotone" dataKey="risk_score" name="Risk Score" stroke="#EF4444" strokeWidth={2} />
                    <Line type="monotone" dataKey="server_load" name="Server Load %" stroke="#00F0FF" strokeWidth={2} />
                  </LineChart>
                </ResponsiveContainer>
              )}
            </div>
          </div>

          {/* Live Console Logs */}
          <div className="rounded-xl bg-[#0F1115] border border-[#2E3440] p-4">
            <div className="flex items-center gap-2 text-xs font-mono text-[#00F0FF] mb-3">
              <Terminal className="w-3.5 h-3.5" />
              <span>LIVE SIMULATION LOG STREAM</span>
            </div>
            <div className="h-44 overflow-y-auto space-y-1.5 font-mono text-[11px]">
              {liveLogs.length === 0 ? (
                <div className="text-[#A1A1AA]">Awaiting simulation events...</div>
              ) : (
                liveLogs.map((l, idx) => (
                  <div
                    key={`${l.tick}-${idx}`}
                    className={
                      l.severity === 'Critical' || l.severity === 'High' ? 'text-[#FCA5A5]' : 'text-[#A1A1AA]'
                    }
                  >
                    {l.message}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Past Simulations History */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
        <h2 className="text-base font-semibold text-[#F4F4F6] mb-3">Simulation History</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#2E3440] text-[#A1A1AA]">
                <th className="py-2 pr-4">Session ID</th>
                <th className="py-2 pr-4">Scenario</th>
                <th className="py-2 pr-4">Intensity</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Blocked / Total</th>
                <th className="py-2 pr-4">Avg Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#2E3440]">
              {simulations.map((s) => (
                <tr
                  key={s.id}
                  onClick={() => {
                    setActiveSim(s);
                    setLiveLogs((s.logs || []).map((l) => ({ tick: l.tick, message: l.message, severity: l.severity })));
                  }}
                  className="hover:bg-[#0F1115]/60 cursor-pointer"
                >
                  <td className="py-2.5 pr-4 font-mono text-[#00F0FF]">
                    {s.session_uid}
                    {s.is_demo && <span className="ml-2 text-[10px] text-[#A1A1AA]">(DEMO)</span>}
                  </td>
                  <td className="py-2.5 pr-4 text-[#F4F4F6]">{s.attack_name}</td>
                  <td className="py-2.5 pr-4 uppercase font-mono text-[#A1A1AA]">{s.intensity}</td>
                  <td className="py-2.5 pr-4 uppercase font-mono">{s.status}</td>
                  <td className="py-2.5 pr-4 font-mono">{s.blocked_requests} / {s.total_requests}</td>
                  <td className="py-2.5 pr-4 font-mono font-semibold">{s.avg_risk_score.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
