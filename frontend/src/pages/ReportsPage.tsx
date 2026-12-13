import { useEffect, useState } from 'react';
import { Download, FileSpreadsheet, FileText, Plus } from 'lucide-react';
import { api } from '../services/api';
import type { SecurityReportItem } from '../types';

export function ReportsPage() {
  const [reports, setReports] = useState<SecurityReportItem[]>([]);
  const [title, setTitle] = useState('CYBER TWIN Security Assessment Report');
  const [format, setFormat] = useState<'pdf' | 'csv'>('pdf');
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadReports = async () => {
    try {
      const list = await api.get<SecurityReportItem[]>('/api/reports');
      setReports(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load reports.');
    }
  };

  useEffect(() => {
    void loadReports();
  }, []);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    setError(null);
    try {
      const created = await api.post<SecurityReportItem>('/api/reports/generate', {
        title,
        report_format: format,
      });
      setReports((prev) => [created, ...prev]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not generate report.');
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (r: SecurityReportItem) => {
    try {
      await api.downloadFile(`/api/reports/${r.id}/download`, `${r.report_uid}.${r.report_format}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed.');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Security Report Generator</h1>
        <p className="text-sm text-[#A1A1AA] mt-1">
          Generate downloadable PDF and CSV assessment reports with topology, ML detection, and before/after defence results.
        </p>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5]">
          {error}
        </div>
      )}

      <form
        onSubmit={handleGenerate}
        className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 grid md:grid-cols-12 gap-4 items-end"
      >
        <div className="md:col-span-6">
          <label className="block text-xs text-[#A1A1AA] mb-1">Report Title</label>
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
            minLength={3}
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
            <option value="pdf">PDF (With Charts)</option>
            <option value="csv">CSV Tables</option>
          </select>
        </div>
        <div className="md:col-span-3">
          <button
            type="submit"
            disabled={generating}
            className="w-full whitespace-nowrap inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            <Plus className="w-4 h-4" />
            <span>{generating ? 'Generating...' : 'Generate Report'}</span>
          </button>
        </div>
      </form>

      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5">
        <h2 className="text-base font-semibold text-[#F4F4F6] mb-4">Generated Reports Archive</h2>
        {reports.length === 0 ? (
          <div className="py-10 text-center text-xs text-[#A1A1AA]">
            No reports generated yet. Choose a format above to create your first report.
          </div>
        ) : (
          <div className="space-y-3">
            {reports.map((r) => (
              <div
                key={r.id}
                className="p-4 rounded-xl bg-[#0F1115] border border-[#2E3440] flex flex-col sm:flex-row sm:items-center justify-between gap-4"
              >
                <div className="flex items-start gap-3">
                  <div className="w-9 h-9 rounded-lg bg-[#1A1D24] border border-[#2E3440] flex items-center justify-center shrink-0">
                    {r.report_format === 'pdf' ? (
                      <FileText className="w-4 h-4 text-[#00F0FF]" />
                    ) : (
                      <FileSpreadsheet className="w-4 h-4 text-[#00F0FF]" />
                    )}
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-[#F4F4F6]">{r.title}</span>
                      <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-[#1A1D24] border border-[#2E3440] text-[#00F0FF]">
                        {r.report_format}
                      </span>
                    </div>
                    <div className="text-xs text-[#A1A1AA] mt-0.5 font-mono">
                      {r.report_uid} · {new Date(r.created_at).toLocaleString()}
                    </div>
                  </div>
                </div>

                <button
                  onClick={() => void handleDownload(r)}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download {r.report_format.toUpperCase()}</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
