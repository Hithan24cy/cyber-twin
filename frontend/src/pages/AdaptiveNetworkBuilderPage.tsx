import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Background,
  ConnectionMode,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
  type Connection,
  type Edge,
  type Node,
} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {
  Activity,
  BadgeCheck,
  Cable,
  Download,
  Globe,
  HardDrive,
  Laptop,
  LayoutGrid,
  Monitor,
  MonitorCog,
  MousePointer,
  Network,
  Play,
  Plus,
  Radar,
  Router,
  ScanSearch,
  Server,
  Shield,
  ShieldCheck,
  Swords,
  Trash2,
  Unlink,
  Upload,
  Wifi,
  Wrench,
} from 'lucide-react';
import { SecurityStatusBadge } from '../components/SecurityScoreGauge';
import { DeviceNode } from '../network/DeviceNode';
import { api } from '../services/api';
import type { VirtualDevice, VirtualNetworkDetail } from '../types';
import type { SecurityScoreData, VulnerabilityItem } from '../types/security';

const nodeTypes = { cyberDevice: DeviceNode };

const PALETTE_DEVICES = [
  { type: 'router', label: 'Router', icon: Router, defaultPorts: [22, 80], os: 'Cisco IOS-XE (Sim)' },
  { type: 'firewall', label: 'Firewall', icon: Shield, defaultPorts: [443], os: 'pfSense 2.7 (Sim)' },
  { type: 'switch', label: 'Switch', icon: Network, defaultPorts: [22], os: 'NX-OS Switch (Sim)' },
  { type: 'server', label: 'Server', icon: Server, defaultPorts: [22, 80, 443], os: 'Ubuntu Server 22.04' },
  { type: 'desktop_pc', label: 'Desktop PC', icon: Monitor, defaultPorts: [443], os: 'Windows 11 Enterprise' },
  { type: 'laptop', label: 'Laptop', icon: Laptop, defaultPorts: [443], os: 'Windows 11 Pro' },
  { type: 'database', label: 'Database', icon: HardDrive, defaultPorts: [5432], os: 'Debian 12 / PostgreSQL' },
  { type: 'access_point', label: 'Access Point', icon: Wifi, defaultPorts: [443], os: 'OpenWrt AP' },
  { type: 'gateway', label: 'Gateway', icon: Globe, defaultPorts: [80, 443], os: 'VyOS Edge Gateway' },
  { type: 'admin_workstation', label: 'Admin PC', icon: MonitorCog, defaultPorts: [22, 3389], os: 'Ubuntu 24.04 SOC' },
] as const;

const CABLE_TYPES = [
  { value: 'ethernet_1g', label: 'Ethernet (1G Port)' },
  { value: 'fiber_10g', label: 'Fiber (10G SFP+)' },
  { value: 'wan_uplink', label: 'WAN Uplink' },
  { value: 'dmz_link', label: 'DMZ Segment Link' },
  { value: 'management_vlan', label: 'Management VLAN' },
] as const;

interface AdaptiveEventItem {
  id: number;
  event_type: string;
  severity: string;
  title: string;
  details: string;
  created_at?: string | null;
}

interface VerifySummary {
  verify_uid: string;
  before_score: number;
  after_score: number;
  checks_passed: number;
  checks_failed: number;
  protective_controls: {
    firewall_active_all: boolean;
    rate_limiting_active_all: boolean;
  };
  attack_mitigation_recheck: {
    attack_type: string;
    original_risk: number;
    defended_risk: number;
    effectiveness_pct: number;
    verdict: string;
  };
  unresolved_count: number;
  unverified_count: number;
  summary: string;
}

function AdaptiveBuilderInner() {
  const { screenToFlowPosition, fitView } = useReactFlow();
  const [inputMode, setInputMode] = useState<'manual' | 'import' | 'discovery'>('manual');
  const [network, setNetwork] = useState<VirtualNetworkDetail | null>(null);
  const [networksList, setNetworksList] = useState<Array<{ id: number; name: string; is_active: boolean }>>([]);
  const [score, setScore] = useState<SecurityScoreData | null>(null);
  const [vulns, setVulns] = useState<VulnerabilityItem[]>([]);
  const [adaptiveEvents, setAdaptiveEvents] = useState<AdaptiveEventItem[]>([]);
  const [selectedDevice, setSelectedDevice] = useState<VirtualDevice | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<number | null>(null);
  const [attackPath, setAttackPath] = useState<number[]>([]);

  // Easy Wire / Port connection state
  const [wireMode, setWireMode] = useState(false);
  const [wireSourceId, setWireSourceId] = useState<number | null>(null);
  const [cableType, setCableType] = useState<string>('ethernet_1g');
  const [quickSrcId, setQuickSrcId] = useState<number>(0);
  const [quickTgtId, setQuickTgtId] = useState<number>(0);

  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const [busyMsg, setBusyMsg] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  // Attack simulation controls inside builder
  const [simTargetId, setSimTargetId] = useState<number>(0);
  const [simType, setSimType] = useState<'brute_force' | 'port_scan' | 'ddos_traffic' | 'data_exfiltration'>('port_scan');

  // Auto-Protect approval modal
  const [showProtectModal, setShowProtectModal] = useState(false);
  const [verifyOutput, setVerifyOutput] = useState<VerifySummary | null>(null);

  // Real-time OS telemetry state
  const [realtimeActive, setRealtimeActive] = useState(false);
  const [realtimeSnap, setRealtimeSnap] = useState<{
    packet_rate: number;
    established_tcp_connections: number;
    listening_tcp_ports: number;
    risk_score: number;
    severity: string;
  } | null>(null);

  // Selected device editable properties
  const [editName, setEditName] = useState('');
  const [editIp, setEditIp] = useState('');
  const [editMac, setEditMac] = useState('');
  const [editOs, setEditOs] = useState('');
  const [editPorts, setEditPorts] = useState('80, 443');
  const [editConnStatus, setEditConnStatus] = useState<'online' | 'offline' | 'disconnected'>('online');
  const [editStatus, setEditStatus] = useState<'normal' | 'suspicious' | 'isolated'>('normal');

  const importRef = useRef<HTMLInputElement | null>(null);

  const syncGraph = useCallback(
    (detail: VirtualNetworkDetail, activePath: number[], wMode: boolean, wSource: number | null, selEdge: number | null) => {
      setNodes((prev) => {
        const prevById = new Map(prev.map((n) => [n.id, n]));
        return detail.devices.map((d) => {
          const existing = prevById.get(String(d.id));
          return {
            ...(existing || {}),
            id: String(d.id),
            type: 'cyberDevice',
            position: { x: d.pos_x, y: d.pos_y },
            data: {
              device: d,
              isUnderAttack: activePath.includes(d.id),
              wireMode: wMode,
              isWireSource: wSource === d.id,
            },
          };
        });
      });

      const rfEdges: Edge[] = detail.connections.map((c) => {
        const isSusp = c.link_type === 'suspicious_probe';
        const isAtk = activePath.includes(c.source_device_id) && activePath.includes(c.target_device_id);
        const blocked = c.status === 'blocked';
        const isSelected = selEdge === c.id;
        return {
          id: `e-${c.id}`,
          source: String(c.source_device_id),
          target: String(c.target_device_id),
          animated: !blocked,
          label: blocked ? 'BLOCKED' : isSusp ? 'SUSPICIOUS' : c.link_type.replace(/_/g, ' '),
          style: {
            stroke: isSelected ? '#F4F4F6' : blocked ? '#71717A' : isAtk || isSusp ? '#EF4444' : '#00F0FF',
            strokeWidth: isSelected ? 3.2 : isAtk || isSusp ? 2.4 : 1.8,
            strokeDasharray: blocked ? '5 5' : undefined,
          },
          labelStyle: { fill: isSelected ? '#00F0FF' : '#A1A1AA', fontSize: 10 },
          labelBgStyle: { fill: '#0F1115' },
        };
      });
      setEdges(rfEdges);
    },
    [setEdges, setNodes]
  );

  const loadWorkspace = useCallback(async () => {
    try {
      const [net, netList, sc, vList, evts, rtStatus] = await Promise.all([
        api.get<VirtualNetworkDetail>('/api/network'),
        api.get<Array<{ id: number; name: string; is_active: boolean }>>('/api/network/list'),
        api.get<SecurityScoreData>('/api/security/score'),
        api.get<VulnerabilityItem[]>('/api/security/vulnerabilities'),
        api.get<AdaptiveEventItem[]>('/api/builder/adaptive-events'),
        api.get<{ enabled: boolean; latest_snapshot: typeof realtimeSnap }>('/api/builder/realtime/status'),
      ]);
      setNetwork(net);
      setNetworksList(netList);
      setScore(sc);
      setVulns(vList);
      setAdaptiveEvents(evts);
      setRealtimeActive(rtStatus.enabled);
      if (rtStatus.latest_snapshot && Object.keys(rtStatus.latest_snapshot).length > 0) {
        setRealtimeSnap(rtStatus.latest_snapshot);
      }
      if (net.devices.length > 0 && simTargetId === 0) {
        const target = net.devices.find((d) => d.device_type === 'server' || d.device_type === 'web_server') || net.devices[0];
        setSimTargetId(target.id);
      }
      if (net.devices.length >= 2 && quickSrcId === 0) {
        setQuickSrcId(net.devices[0].id);
        setQuickTgtId(net.devices[1].id);
      }
      if (selectedDevice) {
        const found = net.devices.find((d) => d.id === selectedDevice.id) || null;
        setSelectedDevice(found);
      }
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to load builder state.' });
    }
  }, [quickSrcId, selectedDevice, simTargetId]);

  const loadWorkspaceRef = useRef(loadWorkspace);
  loadWorkspaceRef.current = loadWorkspace;

  useEffect(() => {
    if (network) {
      syncGraph(network, attackPath, wireMode, wireSourceId, selectedEdgeId);
    }
  }, [network, attackPath, wireMode, wireSourceId, selectedEdgeId, syncGraph]);

  useEffect(() => {
    void loadWorkspaceRef.current();
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${wsProto}//${window.location.host}/ws/telemetry`);
    ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'simulation_tick') {
          setAttackPath(msg.attack_path || []);
          void loadWorkspaceRef.current();
        } else if (msg.type === 'realtime_os_telemetry') {
          setRealtimeSnap(msg);
          void loadWorkspaceRef.current();
        } else if (
          msg.type === 'simulation_completed' ||
          msg.type === 'simulation_stopped' ||
          msg.type === 'adaptive_network_event' ||
          msg.type === 'security_scan_completed'
        ) {
          if (msg.type === 'simulation_completed') setAttackPath([]);
          void loadWorkspaceRef.current();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, []);

  const populateInspector = (dev: VirtualDevice) => {
    setSelectedDevice(dev);
    setEditName(dev.name);
    setEditIp(dev.ip_address);
    setEditMac(dev.mac_address || '02:00:00:00:00:01');
    setEditOs(dev.operating_system || 'Simulated OS');
    setEditPorts((dev.open_ports || []).join(', '));
    setEditConnStatus(dev.connection_status || 'online');
    setEditStatus(dev.status);
  };

  const nextAvailableIp = () => {
    const used = new Set((network?.devices || []).map((d) => d.ip_address));
    const prefix = network?.subnet_cidr?.startsWith('192.168.1.') ? '192.168.1.' : '192.0.2.';
    for (let i = 20; i < 250; i++) {
      const candidate = `${prefix}${i}`;
      if (!used.has(candidate)) return candidate;
    }
    return `${prefix}251`;
  };

  const nextFreePosition = () => {
    const existing = network?.devices || [];
    for (let idx = 0; idx < 40; idx++) {
      const cx = 90 + (idx % 4) * 260;
      const cy = 80 + Math.floor(idx / 4) * 165;
      const collides = existing.some((d) => Math.abs(d.pos_x - cx) < 180 && Math.abs(d.pos_y - cy) < 120);
      if (!collides) return { x: cx, y: cy };
    }
    return { x: 140, y: 120 };
  };

  const addPaletteDevice = async (item: (typeof PALETTE_DEVICES)[number], posX?: number, posY?: number) => {
    if (!network) return;
    setBanner(null);
    const fallbackPos = nextFreePosition();
    const x = posX ?? fallbackPos.x;
    const y = posY ?? fallbackPos.y;
    try {
      const count = network.devices.length + 1;
      await api.post('/api/network/devices', {
        network_id: network.id,
        name: `${item.label}-${count}`,
        device_type: item.type,
        ip_address: nextAvailableIp(),
        operating_system: item.os,
        origin_source: 'simulated',
        connection_status: 'online',
        open_ports: [...item.defaultPorts],
        pos_x: Math.round(x),
        pos_y: Math.round(y),
      });
      setBanner({ kind: 'ok', text: `Added ${item.label} to digital twin.` });
      await loadWorkspace();
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Failed to add device.' });
    }
  };

  const onDragStart = (e: React.DragEvent, deviceType: string) => {
    e.dataTransfer.setData('application/cybertwin-device', deviceType);
    e.dataTransfer.effectAllowed = 'move';
  };

  const onDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    e.dataTransfer.dropEffect = 'move';
  };

  const onDrop = (e: React.DragEvent) => {
    e.preventDefault();
    const type = e.dataTransfer.getData('application/cybertwin-device');
    const item = PALETTE_DEVICES.find((p) => p.type === type);
    if (!item) return;
    const pos = screenToFlowPosition({ x: e.clientX, y: e.clientY });
    void addPaletteDevice(item, pos.x, pos.y);
  };

  const createWireLink = async (sourceId: number, targetId: number, linkLabel: string) => {
    if (!network) return;
    if (sourceId === targetId) {
      setBanner({ kind: 'err', text: 'Pick two different devices to wire together.' });
      return;
    }
    try {
      await api.post('/api/network/connections', {
        network_id: network.id,
        source_device_id: sourceId,
        target_device_id: targetId,
        link_type: linkLabel,
      });
      setBanner({ kind: 'ok', text: `Connected devices with ${linkLabel.replace(/_/g, ' ')} wire.` });
      await loadWorkspace();
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Could not wire devices.' });
    }
  };

  const handleConnect = async (connection: Connection) => {
    if (!connection.source || !connection.target) return;
    await createWireLink(Number(connection.source), Number(connection.target), cableType);
  };

  const handleNodeClick = async (_: React.MouseEvent, node: Node) => {
    const devId = Number(node.id);
    setSelectedEdgeId(null);

    if (wireMode) {
      if (wireSourceId === null) {
        setWireSourceId(devId);
        const dev = network?.devices.find((d) => d.id === devId);
        setBanner({ kind: 'ok', text: `Wire start: ${dev?.name}. Now click the destination device to connect.` });
      } else {
        const src = wireSourceId;
        setWireSourceId(null);
        if (src !== devId) {
          await createWireLink(src, devId, cableType);
        } else {
          setBanner({ kind: 'err', text: 'Wire cancelled (clicked same device).' });
        }
      }
      return;
    }

    const dev = network?.devices.find((d) => d.id === devId);
    if (dev) populateInspector(dev);
  };

  const handleDeleteSelectedEdge = async () => {
    if (!selectedEdgeId) return;
    await api.delete(`/api/network/connections/${selectedEdgeId}`);
    setSelectedEdgeId(null);
    setBanner({ kind: 'ok', text: 'Disconnected wire.' });
    await loadWorkspace();
  };

  const handleAutoArrange = async () => {
    if (!network || network.devices.length === 0) return;
    setBusyMsg('Organizing topology layout...');
    try {
      await Promise.all(
        network.devices.map((d, idx) =>
          api.put(`/api/network/devices/${d.id}`, {
            pos_x: 90 + (idx % 4) * 260,
            pos_y: 80 + Math.floor(idx / 4) * 165,
          })
        )
      );
      await loadWorkspace();
      setTimeout(() => void fitView({ padding: 0.2 }), 150);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleSaveDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedDevice) return;
    const parsedPorts = editPorts
      .split(',')
      .map((p) => Number(p.trim()))
      .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535);
    try {
      await api.put(`/api/network/devices/${selectedDevice.id}`, {
        name: editName,
        ip_address: editIp,
        mac_address: editMac,
        operating_system: editOs,
        open_ports: parsedPorts,
        connection_status: editConnStatus,
        status: editStatus,
      });
      setBanner({ kind: 'ok', text: `Updated ${editName} (${editConnStatus}).` });
      await loadWorkspace();
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Update failed.' });
    }
  };

  const handleDeleteDevice = async (id: number) => {
    await api.delete(`/api/network/devices/${id}`);
    setSelectedDevice(null);
    await loadWorkspace();
  };

  const handleSwitchNetwork = async (netId: number) => {
    await api.post(`/api/network/${netId}/activate`);
    setSelectedDevice(null);
    setSelectedEdgeId(null);
    setSimTargetId(0);
    setQuickSrcId(0);
    await loadWorkspace();
  };

  // ---- Workflow Buttons ----
  const handleLoadDemoNetwork = async () => {
    setBusyMsg('Generating Live Demo Network (R1, FW1, PC-01..05, Server-01)...');
    setVerifyOutput(null);
    try {
      const res = await api.post<{ vulnerabilities_found: number; security_score: number }>('/api/builder/demo-network');
      setBanner({
        kind: 'ok',
        text: `Loaded Demo Network (192.168.1.0/24). Initial scan found ${res.vulnerabilities_found} vulnerabilities; Score ${res.security_score}/100.`,
      });
      setSimTargetId(0);
      setQuickSrcId(0);
      await loadWorkspace();
      setTimeout(() => void fitView({ padding: 0.18 }), 200);
    } finally {
      setBusyMsg(null);
    }
  };

  const handleCreateBlankManual = async () => {
    setBusyMsg('Creating blank virtual network...');
    try {
      await api.post('/api/network', {
        name: `Custom Twin (${new Date().toLocaleTimeString()})`,
        subnet_cidr: '192.168.10.0/24',
        activate: true,
      });
      setSelectedDevice(null);
      setSimTargetId(0);
      setQuickSrcId(0);
      await loadWorkspace();
    } finally {
      setBusyMsg(null);
    }
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusyMsg(`Importing ${file.name} and generating digital twin...`);
    try {
      const form = new FormData();
      form.append('file', file);
      await api.upload('/api/builder/import-file', form);
      setBanner({ kind: 'ok', text: `Imported ${file.name} and generated Digital Twin automatically.` });
      await loadWorkspace();
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Import failed.' });
    } finally {
      setBusyMsg(null);
      e.target.value = '';
    }
  };

  const handleDownloadSampleCsv = () => {
    const csv = [
      'name,device_type,ip_address,mac_address,operating_system,open_ports',
      'Core-R1,router,192.168.50.1,02:AA:00:00:00:01,Cisco IOS-XE,22;80',
      'Edge-FW1,firewall,192.168.50.2,02:AA:00:00:00:02,pfSense 2.7,443',
      'App-Srv,server,192.168.50.10,02:AA:00:00:00:10,Ubuntu 22.04,22;80;443',
      'Client-A,desktop_pc,192.168.50.20,02:AA:00:00:00:20,Windows 11,443',
    ].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cyber-twin-sample-topology.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleRunLocalDiscovery = async () => {
    setBusyMsg('Discovering real local host, open TCP ports, and LAN ARP neighbors...');
    try {
      const res = await api.post<{ security_score: number; live_telemetry: typeof realtimeSnap }>(
        '/api/builder/realtime/discover-host'
      );
      if (res.live_telemetry) setRealtimeSnap(res.live_telemetry);
      setBanner({
        kind: 'ok',
        text: `Discovered your real local host & LAN neighbors (Score ${res.security_score}/100).`,
      });
      await loadWorkspace();
      setTimeout(() => void fitView({ padding: 0.2 }), 180);
    } catch (err) {
      setBanner({ kind: 'err', text: err instanceof Error ? err.message : 'Discovery failed.' });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleToggleRealtimeStream = async () => {
    if (realtimeActive) {
      await api.post('/api/builder/realtime/stop');
      setRealtimeActive(false);
      setBanner({ kind: 'ok', text: 'Real-time OS telemetry stream paused.' });
    } else {
      const res = await api.post<{ enabled: boolean; latest_snapshot: typeof realtimeSnap }>(
        `/api/builder/realtime/start${network ? `?network_id=${network.id}` : ''}`
      );
      setRealtimeActive(res.enabled);
      if (res.latest_snapshot) setRealtimeSnap(res.latest_snapshot);
      setBanner({ kind: 'ok', text: 'Real-Time OS NIC & TCP telemetry streaming every 2.5s.' });
    }
  };

  const handleFullNetworkScan = async () => {
    if (!network) return;
    setBusyMsg('Running FULL NETWORK SECURITY SCAN...');
    try {
      const res = await api.post<{ scan: { scan_uid: string; vulnerabilities_found: number }; score: { overall_score: number } }>(
        '/api/security/scan',
        { network_id: network.id, scan_type: 'full' }
      );
      setBanner({
        kind: 'ok',
        text: `Full Network Scan ${res.scan.scan_uid}: found ${res.scan.vulnerabilities_found} open issue(s). Security Score: ${res.score.overall_score}/100.`,
      });
      await loadWorkspace();
    } finally {
      setBusyMsg(null);
    }
  };

  const handleLaunchAttack = async () => {
    if (!network || !simTargetId) return;
    setBusyMsg('Launching controlled virtual attack simulation...');
    try {
      await api.post('/api/simulations/start', {
        network_id: network.id,
        target_device_id: simTargetId,
        attack_type: simType,
        intensity: 'high',
        duration_seconds: 6,
      });
      setBanner({ kind: 'ok', text: `Attack simulation (${simType}) running inside virtual twin for 6s.` });
    } finally {
      setBusyMsg(null);
    }
  };

  const handleAutoProtect = async () => {
    if (!network) return;
    setShowProtectModal(false);
    setBusyMsg('Applying approved fixes, isolating suspicious devices, and activating firewalls...');
    try {
      const res = await api.post<{
        fixes_applied: number;
        protective_actions: string[];
        verification: { before_score: number; after_score: number };
      }>('/api/builder/auto-protect', {
        network_id: network.id,
        approved_by_admin: true,
        isolate_suspicious_devices: true,
        activate_firewall: true,
      });
      setBanner({
        kind: 'ok',
        text: `Applied ${res.fixes_applied} fix(es) & ${res.protective_actions.length} protection action(s). Score: ${res.verification.before_score} → ${res.verification.after_score}/100.`,
      });
      await loadWorkspace();
    } finally {
      setBusyMsg(null);
    }
  };

  const handleVerifySecurity = async () => {
    if (!network) return;
    setBusyMsg('Verifying fixes, controls, and attack mitigation...');
    try {
      const res = await api.post<VerifySummary>('/api/builder/verify', {
        network_id: network.id,
        attack_type: simType,
      });
      setVerifyOutput(res);
      setBanner({
        kind: 'ok',
        text: `Verified (${res.verify_uid}): Score ${res.before_score} → ${res.after_score}/100 · Attack check: ${res.attack_mitigation_recheck.verdict}.`,
      });
      await loadWorkspace();
    } finally {
      setBusyMsg(null);
    }
  };

  const handleDownloadReport = async () => {
    if (!network) return;
    setBusyMsg('Generating final security PDF report...');
    try {
      const created = await api.post<{ id: number; report_uid: string }>(
        `/api/security/reports/generate?network_id=${network.id}&report_format=pdf`
      );
      await api.downloadFile(`/api/reports/${created.id}/download`, `${created.report_uid}.pdf`);
    } finally {
      setBusyMsg(null);
    }
  };

  const vulnsByDevice = useMemo(() => {
    const map = new Map<string, VulnerabilityItem[]>();
    for (const v of vulns) {
      const key = `${v.device_name} (${v.device_ip})`;
      const arr = map.get(key) || [];
      arr.push(v);
      map.set(key, arr);
    }
    return Array.from(map.entries());
  }, [vulns]);

  return (
    <div className="space-y-4">
      {/* Row 1: Title, Network Switcher & Guided 1-2-3 Workflow */}
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-2xl sm:text-3xl font-bold text-[#F4F4F6]">Adaptive Network Builder</h1>
              <span className="px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-[#00F0FF]/10 text-[#00F0FF] border border-[#00F0FF]/30">
                Score: {score?.overall_score ?? 0}/100
              </span>
            </div>
            <p className="text-xs text-[#A1A1AA] mt-0.5">
              Drag any device onto the canvas · Drag between any port dots or use <b>Wire Mode</b> to connect · Click a wire to disconnect.
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={network?.id || ''}
            onChange={(e) => void handleSwitchNetwork(Number(e.target.value))}
            className="px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs text-[#F4F4F6] max-w-[210px]"
          >
            {networksList.map((n) => (
              <option key={n.id} value={n.id}>{n.name}</option>
            ))}
          </select>

          <button
            onClick={() => void handleRunLocalDiscovery()}
            disabled={Boolean(busyMsg)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-semibold text-[#F4F4F6] hover:border-[#00F0FF]"
            title="Discover your real machine, real listening ports, and LAN ARP neighbors"
          >
            <Radar className="w-3.5 h-3.5 text-[#00F0FF]" />
            <span>Discover Real LAN</span>
          </button>

          <button
            onClick={() => void handleToggleRealtimeStream()}
            className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-semibold border transition ${
              realtimeActive
                ? 'bg-[#10B981]/15 border-[#10B981] text-[#10B981]'
                : 'bg-[#1A1D24] border-[#2E3440] text-[#A1A1AA] hover:border-[#00F0FF]'
            }`}
            title="Stream live OS NIC packet & TCP connection telemetry into the Digital Twin & ML engine"
          >
            <Activity className={`w-3.5 h-3.5 ${realtimeActive ? 'animate-pulse' : ''}`} />
            <span>{realtimeActive ? 'Live OS Stream: ON' : 'Live OS Stream: OFF'}</span>
          </button>

          <button
            onClick={() => void handleLoadDemoNetwork()}
            disabled={Boolean(busyMsg)}
            className="px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#00F0FF]/50 text-xs font-semibold text-[#00F0FF] hover:bg-[#00F0FF]/10"
          >
            Load Demo (192.168.1.x)
          </button>

          <button
            onClick={() => void handleFullNetworkScan()}
            disabled={Boolean(busyMsg)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold hover:opacity-90"
          >
            <ScanSearch className="w-3.5 h-3.5" />
            <span>1. FULL NETWORK SECURITY SCAN</span>
          </button>

          <button
            onClick={() => setShowProtectModal(true)}
            disabled={Boolean(busyMsg)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#F59E0B]/60 text-xs font-semibold text-[#F59E0B] hover:bg-[#F59E0B]/10"
          >
            <Wrench className="w-3.5 h-3.5" />
            <span>2. AUTO FIX & PROTECT</span>
          </button>

          <button
            onClick={() => void handleVerifySecurity()}
            disabled={Boolean(busyMsg)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#10B981]/60 text-xs font-semibold text-[#10B981] hover:bg-[#10B981]/10"
          >
            <BadgeCheck className="w-3.5 h-3.5" />
            <span>3. VERIFY NETWORK SECURITY</span>
          </button>

          <button
            onClick={() => void handleDownloadReport()}
            disabled={Boolean(busyMsg)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[#1A1D24] border border-[#2E3440] text-xs font-medium text-[#F4F4F6] hover:border-[#00F0FF]"
          >
            <Download className="w-3.5 h-3.5" />
            <span>PDF</span>
          </button>
        </div>
      </div>

      {/* Row 2: Canvas Wire/Port Tools + Input Modes */}
      <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-2.5 flex flex-wrap items-center justify-between gap-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center bg-[#0F1115] p-1 rounded-lg border border-[#2E3440]">
            <button
              onClick={() => {
                setWireMode(false);
                setWireSourceId(null);
              }}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md font-medium transition ${
                !wireMode ? 'bg-[#00F0FF] text-[#0F1115]' : 'text-[#A1A1AA] hover:text-[#F4F4F6]'
              }`}
            >
              <MousePointer className="w-3.5 h-3.5" />
              <span>Select / Move</span>
            </button>
            <button
              onClick={() => {
                setWireMode(true);
                setWireSourceId(null);
                setBanner({ kind: 'ok', text: 'Wire Mode ON: Click Device A, then click Device B to connect with a cable.' });
              }}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md font-medium transition ${
                wireMode ? 'bg-[#00F0FF] text-[#0F1115]' : 'text-[#A1A1AA] hover:text-[#F4F4F6]'
              }`}
            >
              <Cable className="w-3.5 h-3.5" />
              <span>Wire Mode (Click A → B)</span>
            </button>
          </div>

          <select
            value={cableType}
            onChange={(e) => setCableType(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
            title="Select cable / port link type"
          >
            {CABLE_TYPES.map((c) => (
              <option key={c.value} value={c.value}>{c.label}</option>
            ))}
          </select>

          <button
            onClick={() => void handleAutoArrange()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6] hover:border-[#00F0FF]"
            title="Auto-arrange nodes in clean grid"
          >
            <LayoutGrid className="w-3.5 h-3.5 text-[#00F0FF]" />
            <span>Auto-Arrange</span>
          </button>

          {selectedEdgeId && (
            <button
              onClick={() => void handleDeleteSelectedEdge()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#EF4444]/15 border border-[#EF4444]/50 text-[#FCA5A5] font-semibold"
            >
              <Unlink className="w-3.5 h-3.5" />
              <span>Disconnect Selected Wire</span>
            </button>
          )}
        </div>

        {/* 3 Input Modes */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center bg-[#0F1115] p-1 rounded-lg border border-[#2E3440]">
            {[
              { id: 'manual', label: 'Manual' },
              { id: 'import', label: 'Import JSON/CSV' },
              { id: 'discovery', label: 'Live Discovery' },
            ].map((m) => (
              <button
                key={m.id}
                onClick={() => setInputMode(m.id as 'manual' | 'import' | 'discovery')}
                className={`px-2.5 py-1 rounded-md font-medium transition ${
                  inputMode === m.id ? 'bg-[#00F0FF]/20 text-[#00F0FF]' : 'text-[#A1A1AA] hover:text-[#F4F4F6]'
                }`}
              >
                {m.label}
              </button>
            ))}
          </div>

          {inputMode === 'manual' && (
            <button
              onClick={() => void handleCreateBlankManual()}
              className="px-2.5 py-1.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6] hover:border-[#00F0FF]"
            >
              + Blank Twin
            </button>
          )}
          {inputMode === 'import' && (
            <>
              <button
                onClick={handleDownloadSampleCsv}
                className="px-2.5 py-1.5 rounded-lg bg-[#0F1115] border border-[#2E3440] text-[#A1A1AA] hover:text-[#F4F4F6]"
              >
                Sample CSV
              </button>
              <button
                onClick={() => importRef.current?.click()}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[#00F0FF] text-[#0F1115] font-semibold"
              >
                <Upload className="w-3.5 h-3.5" />
                <span>Upload File</span>
              </button>
              <input ref={importRef} type="file" accept=".json,.csv" onChange={handleImportFile} className="hidden" />
            </>
          )}
          {inputMode === 'discovery' && (
            <button
              onClick={() => void handleRunLocalDiscovery()}
              className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[#00F0FF] text-[#0F1115] font-semibold"
            >
              <Radar className="w-3.5 h-3.5" />
              <span>Run Local ARP Agent</span>
            </button>
          )}
        </div>
      </div>

      {(busyMsg || banner) && (
        <div
          className={`px-4 py-2 rounded-lg border text-xs ${
            banner?.kind === 'err'
              ? 'bg-[#EF4444]/10 border-[#EF4444]/40 text-[#FCA5A5]'
              : 'bg-[#00F0FF]/10 border-[#00F0FF]/40 text-[#00F0FF]'
          }`}
        >
          {busyMsg || banner?.text}
        </div>
      )}

      {realtimeSnap && (
        <div className="px-4 py-2 rounded-lg bg-[#1A1D24] border border-[#10B981]/40 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
          <span className="text-[#10B981] font-semibold">LIVE OS TELEMETRY</span>
          <span className="text-[#F4F4F6]">Packet Rate: <b className="text-[#00F0FF]">{realtimeSnap.packet_rate}/s</b></span>
          <span className="text-[#F4F4F6]">Established TCP: <b className="text-[#00F0FF]">{realtimeSnap.established_tcp_connections}</b></span>
          <span className="text-[#F4F4F6]">Listening Ports: <b className="text-[#00F0FF]">{realtimeSnap.listening_tcp_ports}</b></span>
          <span className="text-[#F4F4F6]">ML Risk: <b>{realtimeSnap.risk_score}</b> ({realtimeSnap.severity})</span>
        </div>
      )}

      {/* Main Builder Workspace: Palette (All Devices) + Canvas + Quick Wire & Inspector */}
      <div className="grid lg:grid-cols-12 gap-4">
        {/* Drag-and-Drop All Devices Palette */}
        <div className="lg:col-span-2 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-3 space-y-2">
          <div className="flex items-center justify-between pb-1.5 border-b border-[#2E3440]">
            <span className="text-[11px] font-mono uppercase tracking-wider text-[#00F0FF]">All Devices</span>
            <span className="text-[10px] text-[#A1A1AA]">Drag / +</span>
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-1 gap-1.5">
            {PALETTE_DEVICES.map((p) => {
              const Icon = p.icon;
              return (
                <div
                  key={p.type}
                  draggable
                  onDragStart={(e) => onDragStart(e, p.type)}
                  onClick={() => void addPaletteDevice(p)}
                  className="px-2.5 py-2 rounded-lg bg-[#0F1115] border border-[#2E3440] hover:border-[#00F0FF] cursor-grab flex items-center justify-between gap-2 text-xs text-[#F4F4F6] select-none transition"
                  title={`Drag ${p.label} onto canvas or click to add`}
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <Icon className="w-3.5 h-3.5 text-[#00F0FF] shrink-0" />
                    <span className="truncate">{p.label}</span>
                  </div>
                  <Plus className="w-3 h-3 text-[#A1A1AA] shrink-0" />
                </div>
              );
            })}
          </div>
        </div>

        {/* React Flow Digital Twin Canvas */}
        <div
          onDrop={onDrop}
          onDragOver={onDragOver}
          className="lg:col-span-7 h-[560px] rounded-xl bg-[#0F1115] border border-[#2E3440] overflow-hidden relative"
        >
          <div className="pointer-events-none absolute top-3 left-3 z-10 px-3 py-1 rounded-full bg-[#1A1D24]/90 border border-[#2E3440] text-[10px] text-[#A1A1AA]">
            {wireMode
              ? wireSourceId
                ? 'Click destination device to complete wire'
                : 'Wire Mode: Click source device to start cable'
              : 'Tip: Drag any cyan port dot to another port, or switch to Wire Mode'}
          </div>

          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            connectionMode={ConnectionMode.Loose}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onConnect={handleConnect}
            onNodeClick={handleNodeClick}
            onEdgeClick={(_, edge) => {
              const cid = Number(edge.id.replace('e-', ''));
              setSelectedEdgeId(cid);
              setSelectedDevice(null);
            }}
            onPaneClick={() => setSelectedEdgeId(null)}
            onNodeDragStop={async (_, node) => {
              await api.put(`/api/network/devices/${node.id}`, {
                pos_x: Math.round(node.position.x),
                pos_y: Math.round(node.position.y),
              });
            }}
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
        </div>

        {/* Right Panel: Quick Wire + Attack Launcher + Device Inspector */}
        <div className="lg:col-span-3 space-y-3">
          {/* Quick Port / Wire Connector */}
          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-3.5 space-y-2 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-[#F4F4F6]">
              <Cable className="w-3.5 h-3.5 text-[#00F0FF]" />
              <span>Quick Port / Wire Connect</span>
            </div>
            <div className="grid grid-cols-2 gap-1.5">
              <select
                value={quickSrcId}
                onChange={(e) => setQuickSrcId(Number(e.target.value))}
                className="px-2 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
              >
                {network?.devices.map((d) => (
                  <option key={d.id} value={d.id}>{d.name}</option>
                ))}
              </select>
              <select
                value={quickTgtId}
                onChange={(e) => setQuickTgtId(Number(e.target.value))}
                className="px-2 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
              >
                {network?.devices.map((d) => (
                  <option key={d.id} value={d.id}>{d.name}</option>
                ))}
              </select>
            </div>
            <button
              type="button"
              onClick={() => void createWireLink(quickSrcId, quickTgtId, cableType)}
              className="w-full py-1.5 rounded-lg bg-[#00F0FF]/15 border border-[#00F0FF]/40 text-[#00F0FF] font-semibold hover:bg-[#00F0FF]/25"
            >
              Connect Port Wire
            </button>
          </div>

          {/* Quick Attack Launcher */}
          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-3.5 space-y-2 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-[#F4F4F6]">
              <Swords className="w-3.5 h-3.5 text-[#00F0FF]" />
              <span>Virtual Attack Simulator</span>
            </div>
            <select
              value={simTargetId}
              onChange={(e) => setSimTargetId(Number(e.target.value))}
              className="w-full px-2.5 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
            >
              {network?.devices.map((d) => (
                <option key={d.id} value={d.id}>{d.name} ({d.ip_address})</option>
              ))}
            </select>
            <select
              value={simType}
              onChange={(e) => setSimType(e.target.value as typeof simType)}
              className="w-full px-2.5 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
            >
              <option value="port_scan">Port Scanning Simulation</option>
              <option value="brute_force">Brute-Force Login Simulation</option>
              <option value="ddos_traffic">DDoS-Like Traffic Simulation</option>
              <option value="data_exfiltration">Suspicious Data Transfer</option>
            </select>
            <button
              onClick={() => void handleLaunchAttack()}
              className="w-full inline-flex items-center justify-center gap-1.5 py-1.5 rounded-lg bg-[#EF4444]/15 border border-[#EF4444]/50 text-[#FCA5A5] font-semibold hover:bg-[#EF4444]/25"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Run 6s Virtual Attack</span>
            </button>
          </div>

          {/* Device Inspector */}
          <div className="rounded-xl bg-[#1A1D24] border border-[#2E3440] p-3.5 text-xs">
            {!selectedDevice ? (
              <div className="py-5 text-center text-[#A1A1AA]">
                Click any node to configure its Name, IP, MAC, OS, Ports, Status, or remove it.
              </div>
            ) : (
              <form onSubmit={handleSaveDevice} className="space-y-2">
                <div className="flex items-center justify-between pb-1.5 border-b border-[#2E3440]">
                  <div>
                    <div className="font-mono text-[10px] text-[#00F0FF]">
                      {selectedDevice.device_uid} · {selectedDevice.origin_source?.toUpperCase()}
                    </div>
                    <div className="font-semibold text-[#F4F4F6]">{selectedDevice.name}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleDeleteDevice(selectedDevice.id)}
                    className="p-1.5 rounded border border-[#EF4444]/40 text-[#EF4444]"
                    title="Delete device"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>

                <input
                  value={editName}
                  onChange={(e) => setEditName(e.target.value)}
                  placeholder="Device Name"
                  className="w-full px-2.5 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
                />
                <div className="grid grid-cols-2 gap-1.5">
                  <input
                    value={editIp}
                    onChange={(e) => setEditIp(e.target.value)}
                    placeholder="IP Address"
                    className="px-2 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]"
                  />
                  <input
                    value={editPorts}
                    onChange={(e) => setEditPorts(e.target.value)}
                    placeholder="Ports (80,443)"
                    className="px-2 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]"
                  />
                </div>
                <input
                  value={editMac}
                  onChange={(e) => setEditMac(e.target.value)}
                  placeholder="MAC Address"
                  className="w-full px-2.5 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] font-mono text-[#F4F4F6]"
                />
                <input
                  value={editOs}
                  onChange={(e) => setEditOs(e.target.value)}
                  placeholder="Operating System"
                  className="w-full px-2.5 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
                />
                <div className="grid grid-cols-2 gap-1.5">
                  <select
                    value={editConnStatus}
                    onChange={(e) => setEditConnStatus(e.target.value as typeof editConnStatus)}
                    className="px-2 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
                  >
                    <option value="online">Online</option>
                    <option value="offline">Offline</option>
                    <option value="disconnected">Disconnected</option>
                  </select>
                  <select
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value as typeof editStatus)}
                    className="px-2 py-1.5 rounded bg-[#0F1115] border border-[#2E3440] text-[#F4F4F6]"
                  >
                    <option value="normal">Normal</option>
                    <option value="suspicious">Suspicious</option>
                    <option value="isolated">Isolated</option>
                  </select>
                </div>
                <button
                  type="submit"
                  className="w-full py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] font-semibold hover:opacity-90"
                >
                  Save Device Properties
                </button>
              </form>
            )}
          </div>
        </div>
      </div>

      {/* Verification Comparison Banner */}
      {verifyOutput && (
        <div className="rounded-xl bg-[#1A1D24] border border-[#10B981]/50 p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-sm font-bold text-[#10B981]">
              <ShieldCheck className="w-5 h-5" />
              <span>Security Verification Report ({verifyOutput.verify_uid})</span>
            </div>
            <span className="font-mono text-xs text-[#00F0FF]">
              Score: {verifyOutput.before_score} → {verifyOutput.after_score}/100
            </span>
          </div>
          <p className="text-xs text-[#F4F4F6]">{verifyOutput.summary}</p>
          <div className="grid sm:grid-cols-3 gap-3 text-xs">
            <div className="p-3 rounded bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Protective Controls</div>
              <div className="text-[#00F0FF] font-mono mt-0.5">
                Firewall: {verifyOutput.protective_controls.firewall_active_all ? 'ACTIVE' : 'PARTIAL'} · Rate Limit:{' '}
                {verifyOutput.protective_controls.rate_limiting_active_all ? 'ACTIVE' : 'PARTIAL'}
              </div>
            </div>
            <div className="p-3 rounded bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Attack Re-Test ({verifyOutput.attack_mitigation_recheck.attack_type})</div>
              <div className="text-[#F4F4F6] font-mono mt-0.5">
                Risk {verifyOutput.attack_mitigation_recheck.original_risk} → {verifyOutput.attack_mitigation_recheck.defended_risk} ({verifyOutput.attack_mitigation_recheck.effectiveness_pct}%)
              </div>
            </div>
            <div className="p-3 rounded bg-[#0F1115] border border-[#2E3440]">
              <div className="text-[#A1A1AA]">Unresolved / Unverified</div>
              <div className="text-[#F4F4F6] font-mono mt-0.5">
                {verifyOutput.unresolved_count} unresolved · {verifyOutput.unverified_count} unverified
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Per-Device Security Findings & Adaptive Monitoring Feed */}
      <div className="grid lg:grid-cols-12 gap-5">
        <div className="lg:col-span-7 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
          <h2 className="text-base font-semibold text-[#F4F4F6]">Per-Device Security Scan Findings</h2>
          {vulnsByDevice.length === 0 ? (
            <div className="py-8 text-center text-xs text-[#A1A1AA]">
              No scan findings yet. Click <b>1. FULL NETWORK SECURITY SCAN</b> above.
            </div>
          ) : (
            <div className="space-y-3 max-h-80 overflow-y-auto pr-1">
              {vulnsByDevice.map(([devLabel, items]) => (
                <div key={devLabel} className="p-3.5 rounded-xl bg-[#0F1115] border border-[#2E3440] space-y-2">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[#00F0FF]">{devLabel}</span>
                    <span className="font-mono text-[#A1A1AA]">{items.length} check(s)</span>
                  </div>
                  <div className="space-y-1.5">
                    {items.map((v) => (
                      <div key={v.id} className="flex items-center justify-between gap-2 text-[11px] border-t border-[#2E3440] pt-1.5">
                        <span className="text-[#F4F4F6]">{v.title}</span>
                        <SecurityStatusBadge status={v.status_badge} />
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="lg:col-span-5 rounded-xl bg-[#1A1D24] border border-[#2E3440] p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-[#00F0FF]" />
            <h2 className="text-base font-semibold text-[#F4F4F6]">Adaptive Live Monitoring Feed</h2>
          </div>
          <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
            {adaptiveEvents.length === 0 ? (
              <div className="py-8 text-center text-xs text-[#A1A1AA]">
                Add, disconnect, or scan devices to stream live adaptive topology alerts.
              </div>
            ) : (
              adaptiveEvents.map((ev) => (
                <div key={ev.id} className="p-3 rounded-lg bg-[#0F1115] border border-[#2E3440] text-xs space-y-0.5">
                  <div className="flex items-center justify-between">
                    <span className={ev.severity === 'critical' ? 'text-[#EF4444] font-semibold' : 'text-[#00F0FF] font-semibold'}>
                      {ev.title}
                    </span>
                    <span className="font-mono text-[10px] text-[#A1A1AA]">
                      {ev.created_at ? new Date(ev.created_at).toLocaleTimeString() : ''}
                    </span>
                  </div>
                  <p className="text-[#A1A1AA]">{ev.details}</p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Admin Approval Modal for AUTO FIX & PROTECT */}
      {showProtectModal && (
        <div className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
          <div className="w-full max-w-md rounded-2xl bg-[#1A1D24] border border-[#2E3440] p-6 space-y-4">
            <h2 className="text-lg font-bold text-[#F4F4F6]">Approve Auto Fix & Protect</h2>
            <p className="text-xs text-[#A1A1AA] leading-relaxed">
              This will apply supported vulnerability patches, activate virtual firewalls and rate limiting across devices,
              block suspicious virtual connections, and isolate flagged suspicious hosts (e.g. PC-04). Backup snapshots
              are saved for rollback.
            </p>
            <div className="flex justify-end gap-2 pt-2">
              <button
                onClick={() => setShowProtectModal(false)}
                className="px-4 py-2 rounded-lg border border-[#2E3440] text-xs text-[#A1A1AA]"
              >
                Cancel
              </button>
              <button
                onClick={() => void handleAutoProtect()}
                className="px-4 py-2 rounded-lg bg-[#00F0FF] text-[#0F1115] text-xs font-semibold"
              >
                Approve & Protect Network
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export function AdaptiveNetworkBuilderPage() {
  return (
    <ReactFlowProvider>
      <AdaptiveBuilderInner />
    </ReactFlowProvider>
  );
}
