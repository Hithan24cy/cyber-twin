import { Handle, Position, type NodeProps } from '@xyflow/react';
import {
  Database,
  Globe,
  HardDrive,
  Laptop,
  Monitor,
  MonitorCog,
  Network,
  Router,
  Server,
  Shield,
  Wifi,
} from 'lucide-react';
import type { VirtualDevice } from '../types';

export interface DeviceNodeData extends Record<string, unknown> {
  device: VirtualDevice;
  isUnderAttack?: boolean;
  isWireSource?: boolean;
  wireMode?: boolean;
}

const ICON_MAP: Record<string, typeof Server> = {
  gateway: Globe,
  firewall: Shield,
  router: Router,
  switch: Network,
  server: Server,
  web_server: Server,
  database_server: Database,
  database: HardDrive,
  desktop_pc: Monitor,
  laptop: Laptop,
  access_point: Wifi,
  admin_workstation: MonitorCog,
  client: Monitor,
};

const HANDLE_CLS =
  '!bg-[#00F0FF] !w-3 !h-3 !border-2 !border-[#0F1115] hover:!scale-125 transition-transform cursor-crosshair';

export function DeviceNode({ data, selected }: NodeProps) {
  const nodeData = data as DeviceNodeData;
  const device = nodeData.device;
  const Icon = ICON_MAP[device.device_type] || Server;
  const isOffline = device.connection_status === 'offline' || device.connection_status === 'disconnected';

  const borderClass = nodeData.isWireSource
    ? 'border-[#00F0FF] ring-2 ring-[#00F0FF]/60'
    : isOffline
    ? 'border-[#71717A] opacity-60 border-dashed'
    : device.status === 'suspicious'
    ? 'border-[#EF4444]'
    : device.status === 'isolated'
    ? 'border-[#71717A] opacity-75'
    : 'border-[#10B981]/80';

  const badgeClass = isOffline
    ? 'bg-[#71717A]/20 text-[#A1A1AA]'
    : device.status === 'suspicious'
    ? 'bg-[#EF4444]/15 text-[#EF4444]'
    : device.status === 'isolated'
    ? 'bg-[#71717A]/20 text-[#A1A1AA]'
    : 'bg-[#10B981]/15 text-[#10B981]';

  const originTag =
    device.origin_source === 'discovered'
      ? 'DISC'
      : device.origin_source === 'imported'
      ? 'IMP'
      : 'SIM';

  return (
    <div
      className={`group w-56 rounded-xl bg-[#1A1D24] border-2 ${borderClass} ${
        selected && !nodeData.isWireSource ? 'ring-2 ring-[#00F0FF]' : ''
      } ${nodeData.wireMode ? 'cursor-crosshair' : ''} p-3 shadow-md transition`}
    >
      {/* 4-directional port handles (ConnectionMode.Loose allows connecting any port to any port) */}
      <Handle id="port-top" type="source" position={Position.Top} className={HANDLE_CLS} title="Top Port" />
      <Handle id="port-right" type="source" position={Position.Right} className={HANDLE_CLS} title="Right Port" />
      <Handle id="port-bottom" type="source" position={Position.Bottom} className={HANDLE_CLS} title="Bottom Port" />
      <Handle id="port-left" type="source" position={Position.Left} className={HANDLE_CLS} title="Left Port" />

      <div className="flex items-start justify-between gap-2 mb-2">
        <div className="flex items-center gap-2 min-w-0">
          <div className="w-7 h-7 rounded-lg bg-[#0F1115] border border-[#2E3440] flex items-center justify-center shrink-0">
            <Icon className="w-4 h-4 text-[#00F0FF]" />
          </div>
          <div className="min-w-0">
            <div className="text-xs font-semibold text-[#F4F4F6] truncate">{device.name}</div>
            <div className="text-[10px] font-mono text-[#A1A1AA]">{device.ip_address}</div>
          </div>
        </div>
        <div className="flex flex-col items-end gap-1">
          <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono uppercase font-semibold ${badgeClass}`}>
            {isOffline ? device.connection_status : device.status}
          </span>
          <span className="text-[8px] font-mono text-[#00F0FF]">{originTag}</span>
        </div>
      </div>

      <div className="flex items-center justify-between pt-2 border-t border-[#2E3440] text-[10px] font-mono">
        <div className="text-[#A1A1AA]">
          Risk:{' '}
          <span className={device.risk_score >= 60 ? 'text-[#EF4444] font-semibold' : 'text-[#F4F4F6]'}>
            {device.risk_score.toFixed(0)}
          </span>
        </div>
        <div className="text-[#A1A1AA] truncate max-w-[78px]" title={`Open ports: ${(device.open_ports || []).join(', ')}`}>
          P:{(device.open_ports || []).slice(0, 2).join(',') || '—'}
        </div>
        <div className="text-right text-[#A1A1AA]">
          <span className="text-[#00F0FF]">{device.packet_rate.toFixed(0)}</span>/s
        </div>
      </div>
    </div>
  );
}
