import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  ConnectionMode,
  Controls,
  MiniMap,
  ReactFlow,
  type Connection,
  type Edge,
  type Node,
  useEdgesState,
  useNodesState,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Download,
  Link2,
  Plus,
  RefreshCw,
  Save,
  Trash2,
  Upload,
} from 'lucide-react';
import { DeviceNode } from '../network/DeviceNode';
import { api } from '../services/api';
import type { VirtualDevice, VirtualNetworkDetail } from '../types';

const nodeTypes = { cyberDevice: DeviceNode };

const DEVICE_TYPES = [
  { value: 'gateway', label: 'Network Gateway' },
  { value: 'firewall', label: 'Firewall' },
  { value: 'router', label: 'Router' },
  { value: 'web_server', label: 'Web Server' },
  { value: 'database_server', label: 'Database Server' },
  { value: 'admin_workstation', label: 'Admin Workstation' },
  { value: 'client', label: 'Client Computer' },
] as const;

export function NetworkTopologyPage() {
  const [network, setNetwork] = useState<VirtualNetworkDetail | null>(null);
  const [networksList, setNetworksList] = useState<Array<{ id: number; name: string; is_active: boolean }>>([]);
  const [selectedDevice, setSelectedDevice] = useState<VirtualDevice | null>(null);
  const [activeAttackNodes, setActiveAttackNodes] = useState<number[]>([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; msg: string } | null>(null);

  // Add device modal
  const [showAddDevice, setShowAddDevice] = useState(false);
  const [newName, setNewName] = useState('');
  const [newType, setNewType] = useState<VirtualDevice['device_type']>('web_server');
  const [newIp, setNewIp] = useState('192.0.2.60');
  const [newPorts, setNewPorts] = useState('80,443');

  // Connect devices modal
  const [showConnect, setShowConnect] = useState(false);
  const [srcId, setSrcId] = useState<number>(0);
  const [tgtId, setTgtId] = useState<number>(0);

  // New network modal
  const [showNewNet, setShowNewNet] = useState(false);
  const [netName, setNetName] = useState('');
  const [netSubnet, setNetSubnet] = useState('192.0.2.0/24');

  // Edit device form
  const [editName, setEditName] = useState('');
  const [editIp, setEditIp] = useState('');
  const [editStatus, setEditStatus] = useState<VirtualDevice['status']>('normal');

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const syncGraph = useCallback(
    (detail: VirtualNetworkDetail, attackPath: number[]) => {
      const rfNodes: Node[] = detail.devices.map((d) => ({
        id: String(d.id),
        type: 'cyberDevice',
        position: { x: d.pos_x, y: d.pos_y },
        data: { device: d, isUnderAttack: attackPath.includes(d.id) },
      }));

      const rfEdges: Edge[] = detail.connections.map((c) => {
        const isAttackLink =
          attackPath.includes(c.source_device_id) && attackPath.includes(c.target_device_id);
        const blocked = c.status === 'blocked';
        return {
          id: `e-${c.id}`,
          source: String(c.source_device_id),
          target: String(c.target_device_id),
          animated: !blocked && (isAttackLink || c.status === 'active'),
          label: blocked ? 'BLOCKED' : c.link_type,
          style: {
            stroke: blocked ? '#71717A' : isAttackLink ? '#EF4444' : '#00F0FF',
            strokeWidth: isAttackLink ? 2.5 : 1.6,
            strokeDasharray: blocked ? '5 5' : undefined,
          },
          labelStyle: { fill: '#A1A1AA', fontSize: 10 },
          labelBgStyle: { fill: '#0F1115' },
        };
      });

      setNodes(rfNodes);
      setEdges(rfEdges);
    },
    [setNodes, setEdges]
  );

  const loadNetwork = useCallback(async () => {
    setLoading(true);
    try {
      const [detail, list] = await Promise.all([
        api.get<VirtualNetworkDetail>('/api/network'),
        api.get<Array<{ id: number; name: string; is_active: boolean }>>('/api/network/list'),
      ]);
      setNetwork(detail);
      setNetworksList(list);
      syncGraph(detail, activeAttackNodes);
      if (detail.devices.length >= 2 && srcId === 0) {
        setSrcId(detail.devices[0].id);
        setTgtId(detail.devices[1].id);
      }
      if (selectedDevice) {
        const updated = detail.devices.find((d) => d.id === selectedDevice.id) || null;
        setSelectedDevice(updated);
      }
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Failed to load network.' });
    } finally {
      setLoading(false);
    }
  }, [activeAttackNodes, selectedDevice, srcId, syncGraph]);

  useEffect(() => {
    void loadNetwork();
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${wsProto}//${window.location.host}/ws/telemetry`);
    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'simulation_tick') {
          setActiveAttackNodes(msg.attack_path || []);
          void loadNetwork();
        } else if (msg.type === 'simulation_completed' || msg.type === 'simulation_stopped') {
          setActiveAttackNodes([]);
          void loadNetwork();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleSelectNode = (_: React.MouseEvent, node: Node) => {
    const dev = network?.devices.find((d) => String(d.id) === node.id) || null;
    setSelectedDevice(dev);
    if (dev) {
      setEditName(dev.name);
      setEditIp(dev.ip_address);
      setEditStatus(dev.status);
    }
  };

  const handleNodeDragStop = async (_event: unknown, node: Node) => {
    try {
      await api.put(`/api/network/devices/${node.id}`, {
        pos_x: Math.round(node.position.x),
        pos_y: Math.round(node.position.y),
      });
    } catch {
      // ignore minor drag save failures
    }
  };

  const handleConnect = async (connection: Connection) => {
    if (!connection.source || !connection.target || !network) return;
    try {
      await api.post('/api/network/connections', {
        network_id: network.id,
        source_device_id: Number(connection.source),
        target_device_id: Number(connection.target),
        link_type: 'ethernet',
      });
      setFeedback({ type: 'ok', msg: 'Virtual link established.' });
      await loadNetwork();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Failed to connect devices.' });
    }
  };

  const handleAddDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!network) return;
    setFeedback(null);
    const parsedPorts = newPorts
      .split(',')
      .map((p) => Number(p.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
    try {
      await api.post('/api/network/devices', {
        network_id: network.id,
        name: newName,
        device_type: newType,
        ip_address: newIp,
        open_ports: parsedPorts.length ? parsedPorts : [443],
        pos_x: 180 + Math.round(Math.random() * 340),
        pos_y: 110 + Math.round(Math.random() * 240),
      });
      setShowAddDevice(false);
      setNewName('');
      setFeedback({ type: 'ok', msg: 'Virtual device added to digital twin.' });
      await loadNetwork();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Failed to add device.' });
    }
  };

  const handleCreateConnection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!network) return;
    try {
      await api.post('/api/network/connections', {
        network_id: network.id,
        source_device_id: srcId,
        target_device_id: tgtId,
        link_type: 'ethernet',
      });
      setShowConnect(false);
      setFeedback({ type: 'ok', msg: 'Link created between virtual devices.' });
      await loadNetwork();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Could not link devices.' });
    }
  };

  const handleUpdateDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedDevice) return;
    try {
      await api.put(`/api/network/devices/${selectedDevice.id}`, {
        name: editName,
        ip_address: editIp,
        status: editStatus,
      });
      setFeedback({ type: 'ok', msg: `Updated ${editName}.` });
      await loadNetwork();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Update failed.' });
    }
  };

  const handleDeleteDevice = async (deviceId: number) => {
    try {
      await api.delete(`/api/network/devices/${deviceId}`);
      setSelectedDevice(null);
      setFeedback({ type: 'ok', msg: 'Virtual device removed.' });
      await loadNetwork();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Delete failed.' });
    }
  };

  const handleExportTopology = () => {
    if (!network) return;
    const idToIndex = new Map<number, number>();
    network.devices.forEach((d, idx) => idToIndex.set(d.id, idx));
    const snapshot = {
      name: `${network.name} (Exported)`,
      description: network.description || '',
      subnet_cidr: network.subnet_cidr,
      devices: network.devices.map((d) => ({
        name: d.name,
        device_type: d.device_type,
        ip_address: d.ip_address,
        open_ports: d.open_ports,
        pos_x: d.pos_x,
        pos_y: d.pos_y,
      })),
      connections: network.connections.map((c) => ({
        source_index: idToIndex.get(c.source_device_id),
        target_index: idToIndex.get(c.target_device_id),
        link_type: c.link_type,
      })),
    };
    const blob = new Blob([JSON.stringify(snapshot, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cyber-twin-topology-${network.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      await api.post('/api/network/import', parsed);
      setFeedback({ type: 'ok', msg: 'Virtual network configuration loaded.' });
      await loadNetwork();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Invalid topology JSON.' });
    } finally {
      e.target.value = '';
    }
  };

  const handleSwitchNetwork = async (netId: number) => {
    try {
      await api.post(`/api/network/${netId}/activate`);
      setSelectedDevice(null);
      await loadNetwork();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Switch failed.' });
    }
  };

  const handleCreateNetwork = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.post('/api/network', {
        name: netName,
        subnet_cidr: netSubnet,
        description: 'Custom isolated virtual twin workspace',
        activate: true,
      });
      setShowNewNet(false);
      setNetName('');
      setSelectedDevice(null);
      setFeedback({ type: 'ok', msg: 'Created new virtual network.' });
      await loadNetwork();
    } catch (err) {
      setFeedback({ type: 'err', msg: err instanceof Error ? err.message : 'Creation failed.' });
    }
  };

  const stats = useMemo(() => network?.graph_stats, [network]);

  return (
    <div className="space-y-5">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Digital Twin Network</h1>
          <p className="text-sm text-[#A1A1AA] mt-0.5">
            Interactive virtual topology ({network?.subnet_cidr}) · Green = Normal, Red = Suspicious, Grey = Isolated
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            value={network?.id || ''}
            onChange={(e) => void handleSwitchNetwork(Number(e.target.value))}
            className="px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs text-[#F4F4F6]"
          >
            {networksList.map((n) => (
              <option key={n.id} value={n.id}>
                {n.name}
              </option>
            ))}
          </select>

          <button
            onClick={() => setShowNewNet(true)}
            className="px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-medium text-[#F4F4F6] hover:border-[#00F0FF]/60"
          >
            New Network
          </button>

          <button
            onClick={() => setShowAddDevice(true)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Add Device</span>
          </button>

          <button
            onClick={() => setShowConnect(true)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-medium text-[#F4F4F6] hover:border-[#00F0FF]/60"
          >
            <Link2 className="w-3.5 h-3.5 text-[#00F0FF]" />
            <span>Connect</span>
          </button>

          <button
            onClick={handleExportTopology}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-medium text-[#F4F4F6] hover:border-[#00F0FF]/60"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Save JSON</span>
          </button>

          <button
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-medium text-[#F4F4F6] hover:border-[#00F0FF]/60"
          >
            <Upload className="w-3.5 h-3.5" />
            <span>Load JSON</span>
          </button>
          <input ref={fileInputRef} type="file" accept=".json" onChange={handleImportFile} className="hidden" />

          <button
            onClick={() => void loadNetwork()}
            className="p-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-[#00F0FF] hover:border-[#00F0FF]"
            aria-label="Refresh topology"
          >
            <RefreshCw className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {feedback && (
        <div
          className={`px-4 py-2.5 rounded-lg border text-xs ${
            feedback.type === 'ok'
              ? 'bg-[#00F0FF]/10 border-[#00F0FF]/40 text-[#00F0FF]'
              : 'bg-[#EF4444]/10 border-[#EF4444]/40 text-[#FCA5A5]'
          }`}
        >
          {feedback.msg}
        </div>
      )}

      {/* Graph stats bar */}
      {stats && (
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          {[
            { label: 'Total Devices', val: stats.total_nodes },
            { label: 'Active Links', val: `${stats.active_links}/${stats.total_links}` },
            { label: 'Normal', val: stats.normal_devices },
            { label: 'Suspicious', val: stats.suspicious_devices },
            { label: 'Isolated', val: stats.isolated_devices },
          ].map((s) => (
            <div key={s.label} className="px-4 py-2.5 rounded-lg bg-[#1A1D24] border border-[#2E3440] flex items-center justify-between">
              <span className="text-xs text-[#A1A1AA]">{s.label}</span>
              <span className="text-sm font-bold font-mono text-[#F4F4F6]">{s.val}</span>
            </div>
          ))}
        </div>
      )}

      {/* Canvas + Inspector */}
      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-8 h-[540px] rounded-xl bg-[#0F1115] border border-[#2E3440] overflow-hidden relative">
          {loading && !network ? (
            <div className="h-full flex items-center justify-center text-xs text-[#A1A1AA]">
              Building virtual network graph...
            </div>
          ) : (
            <ReactFlow
              nodes={nodes}
              edges={edges}
              nodeTypes={nodeTypes}
              connectionMode={ConnectionMode.Loose}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onNodeClick={handleSelectNode}
              onNodeDragStop={handleNodeDragStop}
              onConnect={handleConnect}
              fitView
            >
              <Background color="#2E3440" gap={22} size={1} />
              <Controls />
              <MiniMap
                nodeColor={(n) => {
                  const dev = (n.data as { device?: VirtualDevice })?.device;
                  if (dev?.status === 'suspicious') return '#EF4444';
                  if (dev?.status === 'isolated') return '#71717A';
                  return '#00F0FF';
                }}
                style={{ backgroundColor: '#1A1D24', border: '1px solid #2E3440' }}
              />
            </ReactFlow>
          )}
        </div>

        {/* Device Properties Inspector */}
        <div className="lg:col-span-4 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 flex flex-col justify-between">
          {!selectedDevice ? (
            <div className="h-full flex flex-col items-center justify-center text-center py-12 space-y-2">
              <div className="text-sm font-semibold text-[#F4F4F6]">No Device Selected</div>
              <p className="text-xs text-[#A1A1AA] max-w-xs">
                Click any virtual device node on the topology canvas to inspect live telemetry, edit properties, isolate,
                or remove it. Drag between node handles to create links.
              </p>
            </div>
          ) : (
            <form onSubmit={handleUpdateDevice} className="space-y-4">
              <div className="flex items-center justify-between pb-3 border-b border-[#2E3440]">
                <div>
                  <div className="text-[11px] font-mono text-[#00F0FF]">{selectedDevice.device_uid}</div>
                  <h3 className="text-base font-semibold text-[#F4F4F6]">{selectedDevice.name}</h3>
                </div>
                <button
                  type="button"
                  onClick={() => void handleDeleteDevice(selectedDevice.id)}
                  className="p-2 rounded-lg border border-[#EF4444]/40 text-[#EF4444] hover:bg-[#EF4444]/10"
                  title="Delete virtual device"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <div className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-[#A1A1AA]">Risk Score</div>
                  <div className="text-lg font-bold font-mono text-[#F4F4F6]">
                    {selectedDevice.risk_score.toFixed(1)}/100
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-[#0F1115] border border-[#2E3440]">
                  <div className="text-[#A1A1AA]">CPU / Traffic</div>
                  <div className="text-lg font-bold font-mono text-[#00F0FF]">
                    {selectedDevice.cpu_load.toFixed(0)}%
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-xs text-[#A1A1AA] mb-1">Device Name</label>
                <input
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
                />
              </div>

              <div>
                <label className="block text-xs text-[#A1A1AA] mb-1">Virtual IP (RFC 5737 / Private Lab)</label>
                <input
                  value={editIp}
                  onChange={(e) => setEditIp(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs font-mono text-[#F4F4F6]"
                />
              </div>

              <div>
                <label className="block text-xs text-[#A1A1AA] mb-1">Device Status</label>
                <select
                  value={editStatus}
                  onChange={(e) => setEditStatus(e.target.value as VirtualDevice['status'])}
                  className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs text-[#F4F4F6]"
                >
                  <option value="normal">Normal (Green)</option>
                  <option value="suspicious">Suspicious (Red)</option>
                  <option value="isolated">Isolated (Grey)</option>
                </select>
              </div>

              <div className="text-xs text-[#A1A1AA]">
                Open Ports:{' '}
                <span className="font-mono text-[#F4F4F6]">
                  {selectedDevice.open_ports.join(', ') || 'None'}
                </span>
              </div>

              <button
                type="submit"
                className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-lg bg-[#00F0FF] text-[#0F1115] font-semibold text-xs hover:opacity-90"
              >
                <Save className="w-3.5 h-3.5" />
                <span>Save Device Changes</span>
              </button>
            </form>
          )}
        </div>
      </div>

      {/* Add Device Modal */}
      {showAddDevice && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <form
            onSubmit={handleAddDevice}
            className="w-full max-w-md rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-6 space-y-4"
          >
            <h2 className="text-lg font-bold text-[#F4F4F6]">Add Virtual Device</h2>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">Device Name</label>
              <input
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                required
                placeholder="Internal API Server"
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
              />
            </div>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">Device Type</label>
              <select
                value={newType}
                onChange={(e) => setNewType(e.target.value as VirtualDevice['device_type'])}
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
              >
                {DEVICE_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">Virtual IP (192.0.2.x / 198.51.100.x)</label>
              <input
                value={newIp}
                onChange={(e) => setNewIp(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm font-mono text-[#F4F4F6]"
              />
            </div>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">Simulated Ports (comma separated)</label>
              <input
                value={newPorts}
                onChange={(e) => setNewPorts(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm font-mono text-[#F4F4F6]"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowAddDevice(false)}
                className="px-4 py-2 rounded-lg border border-[#2E3440] text-xs text-[#A1A1AA]"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold"
              >
                Create Device
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Connect Devices Modal */}
      {showConnect && network && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateConnection}
            className="w-full max-w-md rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-6 space-y-4"
          >
            <h2 className="text-lg font-bold text-[#F4F4F6]">Connect Virtual Devices</h2>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">Source Device</label>
              <select
                value={srcId}
                onChange={(e) => setSrcId(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
              >
                {network.devices.map((d) => (
                  <option key={d.id} value={d.id}>{d.name} ({d.ip_address})</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">Target Device</label>
              <select
                value={tgtId}
                onChange={(e) => setTgtId(Number(e.target.value))}
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
              >
                {network.devices.map((d) => (
                  <option key={d.id} value={d.id}>{d.name} ({d.ip_address})</option>
                ))}
              </select>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowConnect(false)} className="px-4 py-2 rounded-lg border border-[#2E3440] text-xs text-[#A1A1AA]">
                Cancel
              </button>
              <button type="submit" className="px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold">
                Create Link
              </button>
            </div>
          </form>
        </div>
      )}

      {/* New Network Modal */}
      {showNewNet && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateNetwork}
            className="w-full max-w-md rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-6 space-y-4"
          >
            <h2 className="text-lg font-bold text-[#F4F4F6]">Create Virtual Network Twin</h2>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">Network Name</label>
              <input
                value={netName}
                onChange={(e) => setNetName(e.target.value)}
                required
                placeholder="Cloud Microservices Lab"
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm text-[#F4F4F6]"
              />
            </div>
            <div>
              <label className="block text-xs text-[#A1A1AA] mb-1">Documentation Subnet CIDR</label>
              <input
                value={netSubnet}
                onChange={(e) => setNetSubnet(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] text-sm font-mono text-[#F4F4F6]"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button type="button" onClick={() => setShowNewNet(false)} className="px-4 py-2 rounded-lg border border-[#2E3440] text-xs text-[#A1A1AA]">
                Cancel
              </button>
              <button type="submit" className="px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold">
                Create Network
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
