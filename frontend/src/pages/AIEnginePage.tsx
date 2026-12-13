import { useEffect, useState } from 'react';
import { AlertTriangle, BrainCircuit, Info, RefreshCw, Sparkles } from 'lucide-react';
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
import type { VirtualNetworkDetail } from '../types';

interface ModelInfo {
  engine_name: string;
  models: { anomaly_detector: string; attack_classifier: string };
  disclaimer: string;
  metrics: {
    total_samples?: number;
    isolation_forest?: {
      binary_detection_metrics?: Record<string, number>;
    };
    random_forest?: {
      accuracy?: number;
      macro_f1?: number;
      feature_importances?: Record<string, number>;
    };
  };
}

interface AnalysisOutput {
  is_anomalous: boolean;
  predicted_category: string;
  category_label: string;
  risk_score: number;
  severity: string;
  anomaly_score: number;
  classifier_confidence: number;
  class_probabilities: Record<string, number>;
  explanation: string;
  recommended_action: string;
  limitation_note: string;
}

const PRESETS = [
  {
    label: 'Normal Traffic',
    values: { packet_rate: 68, failed_login_count: 0, connection_frequency: 14, unusual_port_count: 0, data_transfer_mb: 7.5, session_frequency: 9, behavior_deviation: 6 },
  },
  {
    label: 'Brute Force',
    values: { packet_rate: 250, failed_login_count: 54, connection_frequency: 78, unusual_port_count: 1, data_transfer_mb: 11, session_frequency: 90, behavior_deviation: 68 },
  },
  {
    label: 'Port Scan',
    values: { packet_rate: 510, failed_login_count: 1, connection_frequency: 165, unusual_port_count: 42, data_transfer_mb: 6, session_frequency: 45, behavior_deviation: 70 },
  },
  {
    label: 'DDoS Spike',
    values: { packet_rate: 4400, failed_login_count: 2, connection_frequency: 950, unusual_port_count: 3, data_transfer_mb: 310, session_frequency: 510, behavior_deviation: 88 },
  },
  {
    label: 'Data Exfiltration',
    values: { packet_rate: 790, failed_login_count: 1, connection_frequency: 52, unusual_port_count: 6, data_transfer_mb: 640, session_frequency: 28, behavior_deviation: 76 },
  },
];

export function AIEnginePage() {
  const [modelInfo, setModelInfo] = useState<ModelInfo | null>(null);
  const [network, setNetwork] = useState<VirtualNetworkDetail | null>(null);
  const [deviceId, setDeviceId] = useState<number>(0);

  const [features, setFeatures] = useState(PRESETS[1].values);
  const [persist, setPersist] = useState(true);
  const [result, setResult] = useState<AnalysisOutput | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [retraining, setRetraining] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadInfo = async () => {
    try {
      const [info, net] = await Promise.all([
        api.get<ModelInfo>('/api/ai/model-info'),
        api.get<VirtualNetworkDetail>('/api/network'),
      ]);
      setModelInfo(info);
      setNetwork(net);
      if (net.devices.length > 0 && deviceId === 0) {
        setDeviceId(net.devices[0].id);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load AI model metadata.');
    }
  };

  useEffect(() => {
    void loadInfo();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setAnalyzing(true);
    setError(null);
    try {
      const res = await api.post<{ analysis: AnalysisOutput }>('/api/ai/analyze', {
        network_id: network?.id,
        device_id: deviceId || undefined,
        ...features,
        persist,
      });
      setResult(res.analysis);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis failed.');
    } finally {
      setAnalyzing(false);
    }
  };

  const handleRetrain = async () => {
    setRetraining(true);
    setError(null);
    try {
      await api.post('/api/ai/retrain');
      await loadInfo();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Model retraining failed.');
    } finally {
      setRetraining(false);
    }
  };

  const importanceData = Object.entries(modelInfo?.metrics.random_forest?.feature_importances || {}).map(
    ([feature, weight]) => ({
      feature: feature.replace(/_/g, ' '),
      importance: Math.round(weight * 1000) / 10,
    })
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">AI Threat Detection & Risk Engine</h1>
          <p className="text-sm text-[#A1A1AA] mt-1">
            Isolation Forest anomaly detection + Random Forest attack categorization with deterministic 0–100 risk scoring.
          </p>
        </div>

        <button
          onClick={() => void handleRetrain()}
          disabled={retraining}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-medium text-[#F4F4F6] hover:border-[#00F0FF]/60 disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 text-[#00F0FF] ${retraining ? 'animate-spin' : ''}`} />
          <span>{retraining ? 'Retraining Models...' : 'Retrain ML Models'}</span>
        </button>
      </div>

      {/* Explicit Scientific Limitation Banner */}
      <div className="p-4 rounded-xl bg-[#1A1D24] border border-[#00F0FF]/30 flex items-start gap-3 text-xs text-[#A1A1AA]">
        <Info className="w-4 h-4 text-[#00F0FF] shrink-0 mt-0.5" />
        <div>
          <span className="text-[#F4F4F6] font-semibold">Transparency Notice: </span>
          {modelInfo?.disclaimer ||
            'Anomaly detection highlights statistical deviation from baseline traffic and does not constitute definitive proof of an attack.'}
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5]">
          {error}
        </div>
      )}

      <div className="grid lg:grid-cols-12 gap-5">
        {/* Telemetry Feature Input Workbench */}
        <form onSubmit={handleAnalyze} className="lg:col-span-5 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-[#F4F4F6]">Analyze Telemetry Vector</h2>
            <BrainCircuit className="w-4 h-4 text-[#00F0FF]" />
          </div>

          <div>
            <div className="text-[11px] text-[#A1A1AA] mb-1.5">Load Sample Telemetry Profile:</div>
            <div className="flex flex-wrap gap-1.5">
              {PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => setFeatures(p.values)}
                  className="px-2.5 py-1 rounded bg-[#0F1115] border border-[#2E3440] text-[11px] text-[#A1A1AA] hover:text-[#00F0FF] hover:border-[#00F0FF]/50"
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div>
            <label className="block text-xs text-[#A1A1AA] mb-1">Affected Virtual Device</label>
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

          <div className="grid grid-cols-2 gap-3">
            {[
              { key: 'packet_rate', label: 'Packet Rate (pkt/s)' },
              { key: 'failed_login_count', label: 'Failed Logins' },
              { key: 'connection_frequency', label: 'Conn Freq (/min)' },
              { key: 'unusual_port_count', label: 'Unusual Ports' },
              { key: 'data_transfer_mb', label: 'Data Volume (MB)' },
              { key: 'session_frequency', label: 'Session Freq (/min)' },
              { key: 'behavior_deviation', label: 'Deviation (%)' },
            ].map((field) => (
              <div key={field.key}>
                <label className="block text-[11px] text-[#A1A1AA] mb-1">{field.label}</label>
                <input
                  type="number"
                  step="any"
                  min={0}
                  value={features[field.key as keyof typeof features]}
                  onChange={(e) =>
                    setFeatures((prev) => ({
                      ...prev,
                      [field.key]: Number(e.target.value),
                    }))
                  }
                  className="w-full px-3 py-1.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs font-mono text-[#F4F4F6]"
                />
              </div>
            ))}
          </div>

          <label className="flex items-center gap-2 text-xs text-[#A1A1AA]">
            <input
              type="checkbox"
              checked={persist}
              onChange={(e) => setPersist(e.target.checked)}
              className="accent-[#00F0FF]"
            />
            <span>Save detection to Threat Intelligence ledger</span>
          </label>

          <button
            type="submit"
            disabled={analyzing}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>{analyzing ? 'Evaluating Features...' : 'Run AI Threat Analysis'}</span>
          </button>
        </form>

        {/* Result Display */}
        <div className="lg:col-span-7 space-y-5">
          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
            {!result ? (
              <div className="h-56 flex flex-col items-center justify-center text-center space-y-2">
                <BrainCircuit className="w-8 h-8 text-[#00F0FF]" />
                <div className="text-sm font-semibold text-[#F4F4F6]">Awaiting Feature Evaluation</div>
                <p className="text-xs text-[#A1A1AA] max-w-sm">
                  Adjust telemetry values or select a preset profile, then click Run AI Threat Analysis to inspect
                  Isolation Forest anomaly scores, Random Forest probabilities, and Risk Score bands.
                </p>
              </div>
            ) : (
              <div className="space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-[#2E3440]">
                  <div>
                    <div className="text-xs font-mono text-[#00F0FF]">
                      {result.is_anomalous ? 'ABNORMAL ACTIVITY DETECTED' : 'NORMAL BASELINE ACTIVITY'}
                    </div>
                    <h3 className="text-xl font-bold text-[#F4F4F6] mt-0.5">{result.category_label}</h3>
                  </div>

                  <span
                    className={`px-3 py-1 rounded-full text-xs font-semibold border ${
                      result.severity === 'Critical'
                        ? 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/40'
                        : result.severity === 'High'
                        ? 'bg-[#F97316]/15 text-[#F97316] border-[#F97316]/40'
                        : result.severity === 'Medium'
                        ? 'bg-[#F59E0B]/15 text-[#F59E0B] border-[#F59E0B]/40'
                        : 'bg-[#10B981]/15 text-[#10B981] border-[#10B981]/40'
                    }`}
                  >
                    {result.severity} Risk ({result.risk_score}/100)
                  </span>
                </div>

                {/* Clearly distinguish Risk Score vs Anomaly Score vs Classifier Confidence */}
                <div className="grid sm:grid-cols-3 gap-3">
                  <div className="p-3.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[11px] text-[#A1A1AA]">Estimated Risk Score</div>
                    <div className="text-2xl font-bold font-mono text-[#F4F4F6] mt-1">{result.risk_score}/100</div>
                    <div className="text-[10px] text-[#A1A1AA] mt-0.5">0–29 Low · 30–59 Med · 60–79 High · 80+ Crit</div>
                  </div>
                  <div className="p-3.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[11px] text-[#A1A1AA]">Isolation Forest Anomaly Score</div>
                    <div className="text-2xl font-bold font-mono text-[#00F0FF] mt-1">
                      {(result.anomaly_score * 100).toFixed(1)}%
                    </div>
                    <div className="text-[10px] text-[#A1A1AA] mt-0.5">Statistical deviation from baseline</div>
                  </div>
                  <div className="p-3.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                    <div className="text-[11px] text-[#A1A1AA]">Random Forest Confidence</div>
                    <div className="text-2xl font-bold font-mono text-[#F4F4F6] mt-1">
                      {(result.classifier_confidence * 100).toFixed(1)}%
                    </div>
                    <div className="text-[10px] text-[#A1A1AA] mt-0.5">Category probability ({result.predicted_category})</div>
                  </div>
                </div>

                <div className="p-3.5 rounded-lg bg-[#0F1115] border border-[#2E3440] space-y-2 text-xs">
                  <div className="font-semibold text-[#F4F4F6] flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 text-[#00F0FF]" />
                    <span>Suspicious Feature Explanation</span>
                  </div>
                  <p className="text-[#A1A1AA] leading-relaxed">{result.explanation}</p>
                </div>

                <div className="p-3.5 rounded-lg bg-[#00F0FF]/5 border border-[#00F0FF]/30 text-xs">
                  <span className="font-semibold text-[#00F0FF]">Suggested Security Action: </span>
                  <span className="text-[#F4F4F6]">{result.recommended_action}</span>
                </div>
              </div>
            )}
          </div>

          {/* Model Performance & Feature Importance */}
          <div className="grid sm:grid-cols-2 gap-5">
            <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
              <h3 className="text-sm font-semibold text-[#F4F4F6] mb-3">Feature Importances (%)</h3>
              <div className="h-44">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={importanceData} layout="vertical">
                    <CartesianGrid stroke="#2E3440" strokeDasharray="3 3" />
                    <XAxis type="number" stroke="#A1A1AA" fontSize={10} />
                    <YAxis dataKey="feature" type="category" stroke="#A1A1AA" fontSize={9.5} width={95} />
                    <Tooltip contentStyle={{ backgroundColor: '#0F1115', borderColor: '#2E3440', fontSize: 11 }} />
                    <Bar dataKey="importance" fill="#00F0FF" radius={[0, 4, 4, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3 text-xs">
              <h3 className="text-sm font-semibold text-[#F4F4F6]">Model Evaluation Summary</h3>
              <div className="p-2.5 rounded bg-[#0F1115] border border-[#2E3440] flex justify-between">
                <span className="text-[#A1A1AA]">Training Dataset</span>
                <span className="font-mono text-[#F4F4F6]">{modelInfo?.metrics.total_samples ?? 0} samples</span>
              </div>
              <div className="p-2.5 rounded bg-[#0F1115] border border-[#2E3440] flex justify-between">
                <span className="text-[#A1A1AA]">Isolation Forest F1</span>
                <span className="font-mono text-[#00F0FF]">
                  {((modelInfo?.metrics.isolation_forest?.binary_detection_metrics?.f1_score ?? 0) * 100).toFixed(1)}%
                </span>
              </div>
              <div className="p-2.5 rounded bg-[#0F1115] border border-[#2E3440] flex justify-between">
                <span className="text-[#A1A1AA]">Random Forest Accuracy</span>
                <span className="font-mono text-[#00F0FF]">
                  {((modelInfo?.metrics.random_forest?.accuracy ?? 0) * 100).toFixed(1)}%
                </span>
              </div>
              <div className="p-2.5 rounded bg-[#0F1115] border border-[#2E3440] flex justify-between">
                <span className="text-[#A1A1AA]">Random Forest Macro-F1</span>
                <span className="font-mono text-[#F4F4F6]">
                  {((modelInfo?.metrics.random_forest?.macro_f1 ?? 0) * 100).toFixed(1)}%
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
