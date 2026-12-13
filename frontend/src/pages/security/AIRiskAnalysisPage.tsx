import { useEffect, useState } from 'react';
import { BrainCircuit, Sparkles } from 'lucide-react';
import { api } from '../../services/api';
import type { VirtualNetworkDetail } from '../../types';

interface RiskAssessmentOutput {
  device_name: string;
  risk_score: number;
  severity: string;
  model_confidence: number;
  anomaly_score: number;
  security_assessment_score: number;
  category_label: string;
  factors: Array<{ factor: string; value: string }>;
  explanation: string;
  recommended_action: string;
}

export function AIRiskAnalysisPage() {
  const [network, setNetwork] = useState<VirtualNetworkDetail | null>(null);
  const [deviceId, setDeviceId] = useState<number>(0);
  const [packetRate, setPacketRate] = useState(520);
  const [failedLogins, setFailedLogins] = useState(24);
  const [connFreq, setConnFreq] = useState(145);
  const [unusualPorts, setUnusualPorts] = useState(14);
  const [dataMb, setDataMb] = useState(85);
  const [result, setResult] = useState<RiskAssessmentOutput | null>(null);
  const [running, setRunning] = useState(false);

  useEffect(() => {
    void api.get<VirtualNetworkDetail>('/api/network').then((net) => {
      setNetwork(net);
      if (net.devices.length > 0) setDeviceId(net.devices[0].id);
    });
  }, []);

  const handleAssess = async (e: React.FormEvent) => {
    e.preventDefault();
    setRunning(true);
    try {
      const res = await api.post<RiskAssessmentOutput>('/api/security/ai-risk', {
        device_id: deviceId || undefined,
        packet_rate: packetRate,
        failed_login_count: failedLogins,
        connection_frequency: connFreq,
        unusual_port_count: unusualPorts,
        data_transfer_mb: dataMb,
        session_frequency: 42,
        behavior_deviation: 65,
      });
      setResult(res);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Unified AI Risk Analysis Engine</h1>
        <p className="text-sm text-[#A1A1AA] mt-1">
          Fuses Isolation Forest, Random Forest, CVSS vulnerabilities, asset exposure, and active security controls.
        </p>
      </div>

      <div className="grid lg:grid-cols-12 gap-5">
        <form onSubmit={handleAssess} className="lg:col-span-5 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-[#F4F4F6]">Asset & Telemetry Context</h2>
            <BrainCircuit className="w-4 h-4 text-[#00F0FF]" />
          </div>

          <div>
            <label className="block text-xs text-[#A1A1AA] mb-1">Virtual Asset</label>
            <select
              value={deviceId}
              onChange={(e) => setDeviceId(Number(e.target.value))}
              className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
            >
              {network?.devices.map((d) => (
                <option key={d.id} value={d.id}>{d.name} ({d.ip_address})</option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-2 gap-3 text-xs">
            <div>
              <label className="block text-[#A1A1AA] mb-1">Packet Rate</label>
              <input type="number" value={packetRate} onChange={(e) => setPacketRate(Number(e.target.value))} className="w-full px-3 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]" />
            </div>
            <div>
              <label className="block text-[#A1A1AA] mb-1">Failed Logins</label>
              <input type="number" value={failedLogins} onChange={(e) => setFailedLogins(Number(e.target.value))} className="w-full px-3 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]" />
            </div>
            <div>
              <label className="block text-[#A1A1AA] mb-1">Conn Freq (/min)</label>
              <input type="number" value={connFreq} onChange={(e) => setConnFreq(Number(e.target.value))} className="w-full px-3 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]" />
            </div>
            <div>
              <label className="block text-[#A1A1AA] mb-1">Unusual Ports</label>
              <input type="number" value={unusualPorts} onChange={(e) => setUnusualPorts(Number(e.target.value))} className="w-full px-3 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]" />
            </div>
            <div className="col-span-2">
              <label className="block text-[#A1A1AA] mb-1">Data Transfer (MB)</label>
              <input type="number" value={dataMb} onChange={(e) => setDataMb(Number(e.target.value))} className="w-full px-3 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]" />
            </div>
          </div>

          <button
            type="submit"
            disabled={running}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>{running ? 'Computing Risk...' : 'Compute AI Risk Assessment'}</span>
          </button>
        </form>

        <div className="lg:col-span-7 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          {!result ? (
            <div className="h-64 flex flex-col items-center justify-center text-center space-y-2">
              <BrainCircuit className="w-8 h-8 text-[#00F0FF]" />
              <div className="text-sm font-semibold text-[#F4F4F6]">Ready for Multi-Factor Risk Evaluation</div>
              <p className="text-xs text-[#A1A1AA] max-w-sm">
                Select a virtual device and click Compute AI Risk Assessment to view separated Risk Score, Model Confidence, and Security Assessment Score.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex items-center justify-between pb-3 border-b border-[#2E3440]">
                <div>
                  <div className="text-xs font-mono text-[#00F0FF]">{result.device_name}</div>
                  <h3 className="text-lg font-bold text-[#F4F4F6]">{result.category_label}</h3>
                </div>
                <span className="px-3 py-1 rounded-full text-xs font-semibold bg-[#EF4444]/15 text-[#EF4444] border border-[#EF4444]/40">
                  {result.severity} Risk
                </span>
              </div>

              <div className="grid sm:grid-cols-3 gap-3 text-xs">
                <div className="p-3.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-[#A1A1AA]">Combined Risk Score</div>
                  <div className="text-2xl font-bold font-mono text-[#EF4444] mt-1">{result.risk_score}/100</div>
                </div>
                <div className="p-3.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-[#A1A1AA]">ML Model Confidence</div>
                  <div className="text-2xl font-bold font-mono text-[#00F0FF] mt-1">{(result.model_confidence * 100).toFixed(1)}%</div>
                </div>
                <div className="p-3.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-[#A1A1AA]">Security Assessment Score</div>
                  <div className="text-2xl font-bold font-mono text-[#F4F4F6] mt-1">{result.security_assessment_score}/100</div>
                </div>
              </div>

              <div className="space-y-2 text-xs">
                <div className="font-semibold text-[#F4F4F6]">Evaluated Risk Factors</div>
                <div className="grid sm:grid-cols-2 gap-2">
                  {result.factors.map((f) => (
                    <div key={f.factor} className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                      <div className="text-[#A1A1AA] text-[11px]">{f.factor}</div>
                      <div className="text-[#F4F4F6] font-medium mt-0.5">{f.value}</div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#A1A1AA]">
                {result.explanation}
              </div>
              <div className="p-3 rounded-lg bg-[#00F0FF]/5 border border-[#00F0FF]/30 text-xs text-[#F4F4F6]">
                <span className="text-[#00F0FF] font-semibold">Recommended Remediation: </span>
                {result.recommended_action}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
