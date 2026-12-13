import { useEffect, useState } from 'react';
import { Radar, RotateCcw, ShieldBan } from 'lucide-react';
import { api } from '../../services/api';
import type { VirtualNetworkDetail } from '../../types';
import type { MonitorEventItem, SecurityPolicyItem } from '../../types/security';

interface ThreatResponseItem {
  id: number;
  response_uid: string;
  action_type: string;
  mode: string;
  status: string;
  notes: string;
  executed_at?: string | null;
}

const ACTIVITIES = [
  { id: 'repeated_failed_logins', label: 'Repeated Failed Logins' },
  { id: 'abnormal_traffic_spike', label: 'Abnormal Traffic Spike' },
  { id: 'suspicious_connection_frequency', label: 'Suspicious Connection Frequency' },
  { id: 'unusual_data_transfer', label: 'Unusual Data Transfer / Exfiltration' },
  { id: 'unexpected_service_activity', label: 'Unexpected Service Activity' },
  { id: 'unauthorized_access_attempt', label: 'Unauthorized Access Attempt' },
];

const RESPONSE_ACTIONS = [
  { id: 'block_connection', label: 'Block Virtual Connection' },
  { id: 'isolate_device', label: 'Isolate Virtual Device' },
  { id: 'firewall_filtering', label: 'Apply Firewall Filtering' },
  { id: 'restrict_session', label: 'Restrict Suspicious Sessions' },
  { id: 'rate_limiting', label: 'Enable Rate Limiting' },
  { id: 'account_lockout', label: 'Lock Account After Failures' },
];

export function ThreatMonitorPage() {
  const [network, setNetwork] = useState<VirtualNetworkDetail | null>(null);
  const [events, setEvents] = useState<MonitorEventItem[]>([]);
  const [responses, setResponses] = useState<ThreatResponseItem[]>([]);
  const [policy, setPolicy] = useState<SecurityPolicyItem | null>(null);

  const [activityType, setActivityType] = useState('repeated_failed_logins');
  const [deviceId, setDeviceId] = useState<number>(0);
  const [probing, setProbing] = useState(false);

  const [selectedEvent, setSelectedEvent] = useState<MonitorEventItem | null>(null);
  const [responseAction, setResponseAction] = useState('rate_limiting');
  const [feedback, setFeedback] = useState<string | null>(null);

  const loadAll = async () => {
    const [net, evts, resps, pol] = await Promise.all([
      api.get<VirtualNetworkDetail>('/api/network'),
      api.get<MonitorEventItem[]>('/api/security/monitor/events'),
      api.get<ThreatResponseItem[]>('/api/security/threat-responses'),
      api.get<SecurityPolicyItem>('/api/security/policy'),
    ]);
    setNetwork(net);
    setEvents(evts);
    setResponses(resps);
    setPolicy(pol);
    if (net.devices.length > 0 && deviceId === 0) setDeviceId(net.devices[0].id);
    if (evts.length > 0 && !selectedEvent) setSelectedEvent(evts[0]);
  };

  useEffect(() => {
    void loadAll();
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${wsProto}//${window.location.host}/ws/telemetry`);
    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'live_security_event' || msg.type === 'continuous_security_update') {
          void loadAll();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleProbe = async () => {
    setProbing(true);
    setFeedback(null);
    try {
      const res = await api.post<{ event: MonitorEventItem; auto_response_triggered: boolean }>(
        '/api/security/monitor/probe',
        { device_id: deviceId || undefined, activity_type: activityType, intensity: 'high' }
      );
      setFeedback(
        `Detected ${res.event.event_uid} (${res.event.severity}). ${
          res.auto_response_triggered ? 'Approved Auto-Response executed!' : 'Awaiting manual or approved response.'
        }`
      );
      setSelectedEvent(res.event);
      await loadAll();
    } finally {
      setProbing(false);
    }
  };

  const toggleResponseMode = async (mode: 'manual' | 'approved_auto') => {
    await api.put('/api/security/policy', { auto_response_mode: mode });
    await loadAll();
  };

  const handleExecuteResponse = async () => {
    const res = await api.post<ThreatResponseItem>('/api/security/threat-response', {
      finding_id: selectedEvent?.id,
      device_id: selectedEvent?.device_id || deviceId || undefined,
      action_type: responseAction,
      approved_by_admin: true,
      mode: 'manual',
    });
    setFeedback(`Executed ${res.response_uid}: ${res.notes}`);
    await loadAll();
  };

  const handleRollbackResponse = async (id: number) => {
    await api.post(`/api/security/threat-response/${id}/rollback`);
    setFeedback('Threat response rolled back safely.');
    await loadAll();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Live Threat Monitor & Automated Response</h1>
          <p className="text-sm text-[#A1A1AA] mt-1">
            Continuous WebSocket event feed with configurable manual or administrator-approved automated responses.
          </p>
        </div>

        <div className="flex items-center gap-2 bg-[#1A1D24] border border-[#2E3440] p-1 rounded-lg text-xs">
          <button
            onClick={() => void toggleResponseMode('manual')}
            className={`px-3 py-1.5 rounded-md font-medium transition ${
              policy?.auto_response_mode === 'manual' ? 'bg-[#00F0FF] text-[#0F1115]' : 'text-[#A1A1AA]'
            }`}
          >
            Manual Response Mode
          </button>
          <button
            onClick={() => void toggleResponseMode('approved_auto')}
            className={`px-3 py-1.5 rounded-md font-medium transition ${
              policy?.auto_response_mode === 'approved_auto' ? 'bg-[#00F0FF] text-[#0F1115]' : 'text-[#A1A1AA]'
            }`}
          >
            Approved Auto-Response
          </button>
        </div>
      </div>

      {feedback && (
        <div className="p-3 rounded-lg bg-[#00F0FF]/10 border border-[#00F0FF]/40 text-xs text-[#00F0FF]">
          {feedback}
        </div>
      )}

      {/* Activity Simulator Bar */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-4 grid sm:grid-cols-12 gap-3 items-end">
        <div className="sm:col-span-5">
          <label className="block text-xs text-[#A1A1AA] mb-1">Simulate / Inspect Suspicious Activity</label>
          <select
            value={activityType}
            onChange={(e) => setActivityType(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
          >
            {ACTIVITIES.map((a) => (
              <option key={a.id} value={a.id}>{a.label}</option>
            ))}
          </select>
        </div>
        <div className="sm:col-span-4">
          <label className="block text-xs text-[#A1A1AA] mb-1">Target Virtual Device</label>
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
        <div className="sm:col-span-3">
          <button
            onClick={() => void handleProbe()}
            disabled={probing}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 px-4 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90 disabled:opacity-50"
          >
            <Radar className="w-3.5 h-3.5" />
            <span>{probing ? 'Monitoring...' : 'Detect Activity'}</span>
          </button>
        </div>
      </div>

      <div className="grid lg:grid-cols-12 gap-5">
        {/* Live Event Feed */}
        <div className="lg:col-span-7 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
          <h2 className="text-base font-semibold text-[#F4F4F6]">Live Security Event Feed</h2>
          {events.length === 0 ? (
            <div className="py-12 text-center text-xs text-[#A1A1AA]">
              No live activity alerts yet. Trigger an activity check above or run an attack simulation.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[420px] overflow-y-auto pr-1">
              {events.map((ev) => (
                <div
                  key={ev.id}
                  onClick={() => setSelectedEvent(ev)}
                  className={`p-3.5 rounded-xl bg-[#0F1115] border cursor-pointer space-y-1.5 text-xs ${
                    selectedEvent?.id === ev.id ? 'border-[#00F0FF]' : 'border-[#2E3440]'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[#00F0FF]">{ev.event_uid} · {ev.device_name}</span>
                    <span className="font-mono text-[11px] text-[#EF4444]">
                      {ev.severity} (Risk {ev.risk_score})
                    </span>
                  </div>
                  <div className="font-semibold text-[#F4F4F6] capitalize">{ev.activity_type.replace(/_/g, ' ')}</div>
                  <p className="text-[#A1A1AA]">{ev.explanation}</p>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Threat Response Action Panel */}
        <div className="lg:col-span-5 space-y-5">
          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-4">
            <h2 className="text-base font-semibold text-[#F4F4F6]">Automated / Manual Response</h2>
            {selectedEvent && (
              <div className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs space-y-1">
                <div className="text-[#00F0FF] font-mono">Target: {selectedEvent.device_name} ({selectedEvent.device_ip})</div>
                <div className="text-[#A1A1AA]">Recommended: {selectedEvent.recommended_response}</div>
              </div>
            )}

            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1.5">Select Safe Virtual Response</label>
              <select
                value={responseAction}
                onChange={(e) => setResponseAction(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
              >
                {RESPONSE_ACTIONS.map((r) => (
                  <option key={r.id} value={r.id}>{r.label}</option>
                ))}
              </select>
            </div>

            <button
              onClick={() => void handleExecuteResponse()}
              className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
            >
              <ShieldBan className="w-3.5 h-3.5" />
              <span>Execute Approved Response</span>
            </button>
          </div>

          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
            <h3 className="text-sm font-semibold text-[#F4F4F6]">Response Action History</h3>
            <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
              {responses.length === 0 ? (
                <div className="text-xs text-[#A1A1AA]">No responses executed yet.</div>
              ) : (
                responses.map((r) => (
                  <div key={r.id} className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs space-y-1">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[#00F0FF]">{r.response_uid}</span>
                      <span className="uppercase font-mono text-[10px] text-[#A1A1AA]">{r.status}</span>
                    </div>
                    <div className="text-[#F4F4F6]">{r.notes}</div>
                    {r.status === 'executed' && (
                      <button
                        onClick={() => void handleRollbackResponse(r.id)}
                        className="inline-flex items-center gap-1 text-[11px] text-[#F59E0B] hover:underline pt-1"
                      >
                        <RotateCcw className="w-3 h-3" />
                        <span>Emergency Rollback</span>
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
