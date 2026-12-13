import { useEffect, useState } from 'react';
import { Download, FileSpreadsheet, FileText, Plus } from 'lucide-react';
import { api } from '../../services/api';
import type { SecurityReportItem } from '../../types';

export function SecurityReportsPage() {
  const [reports, setReports] = useState<SecurityReportItem[]>([]);
  const [title, setTitle] = useState('CYBER TWIN Autonomous Security Improvement Report');
  const [format, setFormat] = useState<'pdf' | 'csv'>('pdf');
  const [generating, setGenerating] = useState(false);

  const loadReports = async () => {
    const list = await api.get<SecurityReportItem[]>('/api/reports');
    setReports(list);
  };

  useEffect(() => {
    void loadReports();
  }, []);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    try {
      const params = new URLSearchParams({ title, report_format: format });
      await api.post(`/api/security/reports/generate?${params.toString()}`);
      await loadReports();
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (r: SecurityReportItem) => {
    await api.downloadFile(`/api/reports/${r.id}/download`, `${r.report_uid}.${r.report_format}`);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Autonomous Security Reports</h1>
        <p className="text-sm text-[#A1A1AA] mt-1">
          Generate downloadable PDF and CSV security improvement reports showing category scores, vulnerabilities, and verification gains.
        </p>
      </div>

      <form onSubmit={handleGenerate} className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 grid md:grid-cols-12 gap-4 items-end">
        <div className="md:col-span-6">
          <label className="block text-xs text-[#A1A1AA] mb-1">Report Title</label>
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
            className="w-full px-3.5 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
          />
        </div>
        <div className="md:col-span-3">
          <label className="block text-xs text-[#A1A1AA] mb-1">Format</label>
          <select
            value={format}
            onChange={(e) => setFormat(e.target.value as 'pdf' | 'csv')}
            className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
          >
            <option value="pdf">PDF Report</option>
            <option value="csv">CSV Export</option>
          </select>
        </div>
        <div className="md:col-span-3">
          <button
            type="submit"
            disabled={generating}
            className="w-full whitespace-nowrap inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
          >
            <Plus className="w-4 h-4" />
            <span>{generating ? 'Generating...' : 'Generate Report'}</span>
          </button>
        </div>
      </form>

      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
        <h2 className="text-base font-semibold text-[#F4F4F6]">Reports Archive</h2>
        {reports.length === 0 ? (
          <div className="py-10 text-center text-xs text-[#A1A1AA]">No reports generated yet.</div>
        ) : (
          reports.map((r) => (
            <div key={r.id} className="p-4 rounded-xl bg-[#0F1115] border border-[#2E3440] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                {r.report_format === 'pdf' ? <FileText className="w-4 h-4 text-[#00F0FF]" /> : <FileSpreadsheet className="w-4 h-4 text-[#00F0FF]" />}
                <div>
                  <div className="text-sm font-semibold text-[#F4F4F6]">{r.title}</div>
                  <div className="text-xs font-mono text-[#A1A1AA]">{r.report_uid} · {new Date(r.created_at).toLocaleString()}</div>
                </div>
              </div>
              <button
                onClick={() => void handleDownload(r)}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download {r.report_format.toUpperCase()}</span>
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
