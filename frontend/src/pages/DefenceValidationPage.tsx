import { useEffect, useState } from 'react';
import { CheckCircle2, RotateCcw, ShieldCheck } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../services/api';
import type { DefenceTestResult, SimulationSession, VirtualNetworkDetail } from '../types';

const DEFENCE_CHOICES = [
  { id: 'rate_limiting', name: 'Rate Limiting', desc: 'Caps burst packet & authentication request rates per virtual source.' },
  { id: 'firewall_filtering', name: 'Firewall Filtering', desc: 'Blocks unauthorized service ports and malformed probe traffic.' },
  { id: 'account_lockout', name: 'Account Lockout Policy', desc: 'Locks virtual credentials temporarily after repeated login failures.' },
  { id: 'device_isolation', name: 'Suspicious Device Isolation', desc: 'Quarantines compromised virtual nodes and blocks all twin links.' },
  { id: 'connection_restriction', name: 'Connection Restrictions', desc: 'Enforces strict allowlist routing across virtual subnets.' },
  { id: 'traffic_filtering', name: 'Deep Traffic Filtering', desc: 'Drops anomalous payload floods and large unauthorized transfers.' },
] as const;

export function DefenceValidationPage() {
  const [network, setNetwork] = useState<VirtualNetworkDetail | null>(null);
  const [simulations, setSimulations] = useState<SimulationSession[]>([]);
  const [results, setResults] = useState<DefenceTestResult[]>([]);
  const [selectedSimId, setSelectedSimId] = useState<string>('');
  const [attackType, setAttackType] = useState<SimulationSession['attack_type']>('ddos_traffic');
  const [targetDeviceId, setTargetDeviceId] = useState<number>(0);
  const [defenceType, setDefenceType] = useState<string>('rate_limiting');
  const [latestResult, setLatestResult] = useState<DefenceTestResult | null>(null);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadAll = async () => {
    try {
      const [net, sims, resList] = await Promise.all([
        api.get<VirtualNetworkDetail>('/api/network'),
        api.get<SimulationSession[]>('/api/simulations'),
        api.get<DefenceTestResult[]>('/api/defence/results'),
      ]);
      setNetwork(net);
      setSimulations(sims);
      setResults(resList);
      if (net.devices.length > 0 && targetDeviceId === 0) {
        setTargetDeviceId(net.devices[0].id);
      }
      if (resList.length > 0 && !latestResult) {
        setLatestResult(resList[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load defence data.');
    }
  };

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleRunTest = async () => {
    if (!network) return;
    setTesting(true);
    setError(null);
    try {
      const payload: Record<string, unknown> = {
        network_id: network.id,
        defence_type: defenceType,
        intensity: 'high',
      };
      if (selectedSimId) {
        payload.baseline_simulation_id = Number(selectedSimId);
      } else {
        payload.attack_type = attackType;
        payload.target_device_id = targetDeviceId || undefined;
      }

      const res = await api.post<DefenceTestResult>('/api/defence/test', payload);
      setLatestResult(res);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Defence test failed.');
    } finally {
      setTesting(false);
    }
  };

  const handleRestoreDevice = async (devId: number) => {
    try {
      await api.post(`/api/defence/restore-device/${devId}`);
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not restore device.');
    }
  };

  const comparisonChart = latestResult
    ? [
        { metric: 'Packet Rate / 40', before: Math.round(latestResult.original_traffic_level / 40), after: Math.round(latestResult.defended_traffic_level / 40) },
        { metric: 'Server Load (%)', before: latestResult.original_server_load, after: latestResult.defended_server_load },
        { metric: 'Risk Score', before: latestResult.original_risk_score, after: latestResult.defended_risk_score },
      ]
    : [];

  const isolatedDevices = network?.devices.filter((d) => d.status === 'isolated') || [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Defence Validation Center</h1>
        <p className="text-sm text-[#A1A1AA] mt-1">
          Apply virtual countermeasures and re-run identical attack conditions to measure before-and-after security improvements.
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5]">
          {error}
        </div>
      )}

      {isolatedDevices.length > 0 && (
        <div className="p-4 rounded-xl bg-[#1A1D24] border border-[#2E3440] flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-[#A1A1AA]">
            <span className="text-[#F4F4F6] font-semibold">Quarantined Virtual Nodes: </span>
            {isolatedDevices.map((d) => `${d.name} (${d.ip_address})`).join(', ')}
          </div>
          <div className="flex flex-wrap gap-2">
            {isolatedDevices.map((d) => (
              <button
                key={d.id}
                onClick={() => void handleRestoreDevice(d.id)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0F1115] border border-[#00F0FF]/40 text-xs text-[#00F0FF] hover:bg-[#00F0FF]/10"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Restore {d.name}</span>
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-5">
        {/* Controls */}
        <div className="lg:col-span-5 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
          <h2 className="text-base font-semibold text-[#F4F4F6]">Configure Defence Test</h2>

          <div>
            <label className="block text-xs text-[#A1A1AA] mb-1">1. Detected Attack / Simulation Baseline</label>
            <select
              value={selectedSimId}
              onChange={(e) => setSelectedSimId(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
            >
              <option value="">Run Custom Attack Baseline</option>
              {simulations.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.session_uid} — {s.attack_name} (Risk {s.avg_risk_score.toFixed(1)})
                </option>
              ))}
            </select>
          </div>

          {!selectedSimId && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-[#A1A1AA] mb-1">Attack Vector</label>
                <select
                  value={attackType}
                  onChange={(e) => setAttackType(e.target.value as SimulationSession['attack_type'])}
                  className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
                >
                  <option value="ddos_traffic">DDoS-Like Traffic</option>
                  <option value="brute_force">Brute-Force Login</option>
                  <option value="port_scan">Port Scan</option>
                  <option value="data_exfiltration">Data Exfiltration</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-[#A1A1AA] mb-1">Target Device</label>
                <select
                  value={targetDeviceId}
                  onChange={(e) => setTargetDeviceId(Number(e.target.value))}
                  className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
                >
                  {network?.devices.map((d) => (
                    <option key={d.id} value={d.id}>{d.name}</option>
                  ))}
                </select>
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs text-[#A1A1AA] mb-2">2. Select Defensive Mechanism</label>
            <div className="space-y-2">
              {DEFENCE_CHOICES.map((d) => (
                <button
                  key={d.id}
                  type="button"
                  onClick={() => setDefenceType(d.id)}
                  className={`w-full text-left p-2.5 rounded-lg border transition ${
                    defenceType === d.id
                      ? 'bg-[#00F0FF]/10 border-[#00F0FF] text-[#F4F4F6]'
                      : 'bg-[#0F1115] border-[#2E3440] text-[#A1A1AA] hover:border-[#00F0FF]/40'
                  }`}
                >
                  <div className="text-xs font-semibold text-[#F4F4F6]">{d.name}</div>
                  <div className="text-[11px] text-[#A1A1AA]">{d.desc}</div>
                </button>
              ))}
            </div>
          </div>

          <button
            type="button"
            disabled={testing}
            onClick={() => void handleRunTest()}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            <ShieldCheck className="w-4 h-4" />
            <span>{testing ? 'Validating Defence...' : 'Apply & Validate Defence'}</span>
          </button>
        </div>

        {/* Before vs After Results */}
        <div className="lg:col-span-7 space-y-5">
          {latestResult && (
            <>
              <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-[#2E3440]">
                  <div>
                    <div className="text-[11px] font-mono text-[#00F0FF]">
                      {latestResult.test_uid} {latestResult.is_demo ? '· DEMO DATA' : ''}
                    </div>
                    <h3 className="text-lg font-bold text-[#F4F4F6]">{latestResult.defence_name}</h3>
                  </div>
                  <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-[#00F0FF]/15 text-[#00F0FF] border border-[#00F0FF]/40">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    <span>{latestResult.verdict}</span>
                  </span>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
                  <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[#A1A1AA]">Traffic (Before → After)</div>
                    <div className="text-sm font-bold font-mono text-[#F4F4F6] mt-1">
                      {latestResult.original_traffic_level.toFixed(0)} →{' '}
                      <span className="text-[#00F0FF]">{latestResult.defended_traffic_level.toFixed(0)}</span> pkt/s
                    </div>
                  </div>
                  <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[#A1A1AA]">Blocked Requests</div>
                    <div className="text-sm font-bold font-mono text-[#00F0FF] mt-1">
                      {latestResult.blocked_requests} / {latestResult.total_requests}
                    </div>
                  </div>
                  <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[#A1A1AA]">Remaining Suspicious</div>
                    <div className="text-sm font-bold font-mono text-[#F59E0B] mt-1">
                      {latestResult.remaining_suspicious_activity.toFixed(1)}%
                    </div>
                  </div>
                  <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[#A1A1AA]">Server Load (Before → After)</div>
                    <div className="text-sm font-bold font-mono text-[#F4F4F6] mt-1">
                      {latestResult.original_server_load.toFixed(1)}% →{' '}
                      <span className="text-[#00F0FF]">{latestResult.defended_server_load.toFixed(1)}%</span>
                    </div>
                  </div>
                  <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[#A1A1AA]">Defence Effectiveness</div>
                    <div className="text-lg font-bold font-mono text-[#00F0FF] mt-1">
                      {latestResult.effectiveness_pct.toFixed(1)}%
                    </div>
                  </div>
                  <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[#A1A1AA]">Risk Reduction</div>
                    <div className="text-lg font-bold font-mono text-[#10B981] mt-1">
                      -{latestResult.security_improvement_pct.toFixed(1)} pts
                    </div>
                  </div>
                </div>

                <p className="text-xs text-[#A1A1AA]">{latestResult.notes}</p>
              </div>

              <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
                <h3 className="text-sm font-semibold text-[#F4F4F6] mb-3">Before vs After Defence Impact</h3>
                <div className="h-56">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={comparisonChart}>
                      <CartesianGrid stroke="#2E3440" strokeDasharray="3 3" />
                      <XAxis dataKey="metric" stroke="#A1A1AA" fontSize={11} />
                      <YAxis stroke="#A1A1AA" fontSize={11} />
                      <Tooltip contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', fontSize: 12 }} />
                      <Bar dataKey="before" name="Before Defence" fill="#EF4444" radius={[4, 4, 0, 0]} />
                      <Bar dataKey="after" name="After Defence" fill="#00F0FF" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* History */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
        <h2 className="text-base font-semibold text-[#F4F4F6] mb-3">Validation Ledger</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#2E3440] text-[#A1A1AA]">
                <th className="py-2 pr-4">Test ID</th>
                <th className="py-2 pr-4">Defence Applied</th>
                <th className="py-2 pr-4">Blocked</th>
                <th className="py-2 pr-4">Risk Before → After</th>
                <th className="py-2 pr-4">Effectiveness</th>
                <th className="py-2 pr-4">Verdict</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#2E3440]">
              {results.map((r) => (
                <tr key={r.id} onClick={() => setLatestResult(r)} className="hover:bg-[#0F1115]/60 cursor-pointer">
                  <td className="py-2.5 pr-4 font-mono text-[#00F0FF]">{r.test_uid}</td>
                  <td className="py-2.5 pr-4 text-[#F4F4F6]">{r.defence_name}</td>
                  <td className="py-2.5 pr-4 font-mono">{r.blocked_requests}/{r.total_requests}</td>
                  <td className="py-2.5 pr-4 font-mono">{r.original_risk_score} → {r.defended_risk_score}</td>
                  <td className="py-2.5 pr-4 font-mono text-[#00F0FF]">{r.effectiveness_pct}%</td>
                  <td className="py-2.5 pr-4 text-[#A1A1AA]">{r.verdict}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
