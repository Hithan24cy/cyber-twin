import { useCallback, useEffect, useState } from 'react';
import { Check, Download, Search, ShieldAlert } from 'lucide-react';
import { api } from '../services/api';
import type { DetectedAnomaly } from '../types';

export function ThreatIntelligencePage() {
  const [threats, setThreats] = useState<DetectedAnomaly[]>([]);
  const [selected, setSelected] = useState<DetectedAnomaly | null>(null);
  const [severityFilter, setSeverityFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);

  const fetchThreats = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (severityFilter) params.set('severity', severityFilter);
      if (categoryFilter) params.set('category', categoryFilter);
      if (search.trim()) params.set('search', search.trim());
      const queryStr = params.toString() ? `?${params.toString()}` : '';
      const data = await api.get<DetectedAnomaly[]>(`/api/ai/detection-history${queryStr}`);
      setThreats(data);
      if (selected) {
        setSelected(data.find((d) => d.id === selected.id) || null);
      }
    } finally {
      setLoading(false);
    }
  }, [categoryFilter, search, selected, severityFilter]);

  useEffect(() => {
    void fetchThreats();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severityFilter, categoryFilter]);

  const handleStatusUpdate = async (id: number, status: 'investigated' | 'mitigated') => {
    const updated = await api.patch<DetectedAnomaly>(`/api/ai/threats/${id}`, { status });
    setThreats((prev) => prev.map((t) => (t.id === id ? updated : t)));
    setSelected(updated);
  };

  const handleExportCsv = () => {
    const headers = ['Threat ID', 'Category', 'Device', 'IP', 'Severity', 'Risk Score', 'Status', 'Detected At', 'Recommended Action'];
    const rows = threats.map((t) => [
      t.threat_uid,
      t.predicted_category,
      t.device_name || 'N/A',
      t.device_ip || 'N/A',
      t.severity,
      t.risk_score,
      t.status,
      t.detected_at,
      `"${t.recommended_action.replace(/"/g, '""')}"`,
    ]);
    const csv = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cyber-twin-threat-intelligence.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Threat Intelligence Center</h1>
          <p className="text-sm text-[#A1A1AA] mt-1">
            Inspect detected virtual anomalies, filter by severity or attack vector, and track mitigation status.
          </p>
        </div>

        <button
          onClick={handleExportCsv}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Export Events CSV</span>
        </button>
      </div>

      {/* Filters */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-4 flex flex-wrap items-center gap-3">
        <div className="flex-1 min-w-[200px] relative">
          <Search className="w-4 h-4 text-[#A1A1AA] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') void fetchThreats();
            }}
            placeholder="Search Threat ID, device, or explanation..."
            className="w-full pl-9 pr-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
          />
        </div>

        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical (80–100)</option>
          <option value="High">High (60–79)</option>
          <option value="Medium">Medium (30–59)</option>
          <option value="Low">Low (0–29)</option>
        </select>

        <select
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
        >
          <option value="">All Attack Types</option>
          <option value="brute_force">Brute Force</option>
          <option value="port_scan">Port Scan</option>
          <option value="ddos_traffic">DDoS Traffic</option>
          <option value="data_exfiltration">Data Exfiltration</option>
          <option value="normal">Normal</option>
        </select>

        <button
          onClick={() => void fetchThreats()}
          className="px-4 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#00F0FF] hover:border-[#00F0FF]"
        >
          Apply
        </button>
      </div>

      {/* Table + Details */}
      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-8 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 overflow-x-auto">
          {loading ? (
            <div className="py-12 text-center text-xs text-[#A1A1AA]">Loading threat events...</div>
          ) : threats.length === 0 ? (
            <div className="py-12 text-center text-xs text-[#A1A1AA]">No matching security events found.</div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#2E3440] text-[#A1A1AA]">
                  <th className="py-2 pr-3">Threat ID</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Affected Device</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2E3440]">
                {threats.map((t) => (
                  <tr
                    key={t.id}
                    onClick={() => setSelected(t)}
                    className={`cursor-pointer hover:bg-[#0F1115]/70 ${selected?.id === t.id ? 'bg-[#00F0FF]/5' : ''}`}
                  >
                    <td className="py-2.5 pr-3 font-mono text-[#00F0FF]">
                      {t.threat_uid}
                      {t.is_demo && <span className="ml-1.5 text-[9px] text-[#A1A1AA]">DEMO</span>}
                    </td>
                    <td className="py-2.5 pr-3 text-[#F4F4F6]">{t.predicted_category.replace(/_/g, ' ')}</td>
                    <td className="py-2.5 pr-3 text-[#A1A1AA]">{t.device_name || 'Virtual Subnet'}</td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          t.severity === 'Critical'
                            ? 'bg-[#EF4444]/15 text-[#EF4444]'
                            : t.severity === 'High'
                            ? 'bg-[#F97316]/15 text-[#F97316]'
                            : t.severity === 'Medium'
                            ? 'bg-[#F59E0B]/15 text-[#F59E0B]'
                            : 'bg-[#10B981]/15 text-[#10B981]'
                        }`}
                      >
                        {t.severity}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono">{t.risk_score.toFixed(1)}</td>
                    <td className="py-2.5 pr-3 uppercase font-mono text-[11px]">{t.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="lg:col-span-4 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
          {!selected ? (
            <div className="h-full flex flex-col items-center justify-center text-center py-12 space-y-2">
              <ShieldAlert className="w-7 h-7 text-[#00F0FF]" />
              <div className="text-sm font-semibold text-[#F4F4F6]">Select a Threat Event</div>
              <p className="text-xs text-[#A1A1AA]">
                Click any row to inspect feature evidence, ML confidence, and take action.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              <div className="pb-3 border-b border-[#2E3440]">
                <div className="text-[11px] font-mono text-[#00F0FF]">{selected.threat_uid}</div>
                <h3 className="text-base font-bold text-[#F4F4F6] capitalize">
                  {selected.predicted_category.replace(/_/g, ' ')}
                </h3>
                <div className="text-xs text-[#A1A1AA] mt-0.5">
                  {selected.device_name} ({selected.device_ip || 'N/A'}) · {new Date(selected.detected_at).toLocaleString()}
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <div className="p-2.5 rounded bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-[#A1A1AA]">Risk Score</div>
                  <div className="text-base font-bold font-mono text-[#F4F4F6]">{selected.risk_score}/100</div>
                </div>
                <div className="p-2.5 rounded bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-[#A1A1AA]">Model Confidence</div>
                  <div className="text-base font-bold font-mono text-[#00F0FF]">
                    {(selected.classifier_confidence * 100).toFixed(0)}%
                  </div>
                </div>
              </div>

              <div className="text-xs space-y-1">
                <div className="font-semibold text-[#F4F4F6]">Explanation</div>
                <p className="text-[#A1A1AA] leading-relaxed">{selected.explanation}</p>
              </div>

              <div className="text-xs space-y-1 p-3 rounded bg-[#0F1115] border border-[#2E3440]">
                <div className="font-semibold text-[#00F0FF]">Recommended Action</div>
                <p className="text-[#F4F4F6]">{selected.recommended_action}</p>
              </div>

              <div className="flex gap-2 pt-2">
                <button
                  onClick={() => void handleStatusUpdate(selected.id, 'investigated')}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6] hover:border-[#00F0FF]"
                >
                  <Check className="w-3.5 h-3.5 text-[#00F0FF]" />
                  <span>Mark Investigated</span>
                </button>
                <button
                  onClick={() => void handleStatusUpdate(selected.id, 'mitigated')}
                  className="flex-1 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
                >
                  Mark Mitigated
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
