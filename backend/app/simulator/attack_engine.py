from __future__ import annotations

import asyncio
import math
import random
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.ai.engine import get_threat_engine
from app.database.session import SessionLocal
from app.models.entities import (
    AttackEvent,
    DetectedAnomaly,
    NetworkConnection,
    NetworkMetric,
    SimulationSession,
    VirtualDevice,
)
from app.simulator.network_twin import find_virtual_attack_path
from app.simulator.ws_manager import ws_manager

ATTACK_CATALOG = {
    "brute_force": {
        "name": "Brute-Force Login Simulation",
        "description": "Simulates repeated authentication failures from virtual lab sources against a target host.",
        "source_ip": "198.51.100.24",
        "ports": [22, 443, 3389],
    },
    "port_scan": {
        "name": "Port Scanning Simulation",
        "description": "Simulates virtual TCP/UDP port discovery probes across service ports.",
        "source_ip": "198.51.100.41",
        "ports": [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389, 5432, 8080, 8443],
    },
    "ddos_traffic": {
        "name": "DDoS-Like Traffic Simulation",
        "description": "Generates artificial high-rate virtual packet floods inside the isolated twin.",
        "source_ip": "203.0.113.88",
        "ports": [80, 443],
    },
    "data_exfiltration": {
        "name": "Suspicious Data Transfer Simulation",
        "description": "Simulates abnormal outbound payload transfers between virtual hosts and external test-net endpoints.",
        "source_ip": "203.0.113.109",
        "ports": [443, 8443, 9001],
    },
}

INTENSITY_MULTIPLIER = {
    "low": 0.65,
    "medium": 1.0,
    "high": 1.45,
    "critical": 1.95,
}

DEFENCE_CATALOG = {
    "rate_limiting": {
        "name": "Rate Limiting",
        "block_rates": {"ddos_traffic": 0.78, "brute_force": 0.74, "port_scan": 0.55, "data_exfiltration": 0.42},
        "traffic_reduction": 0.72,
    },
    "firewall_filtering": {
        "name": "Firewall Filtering",
        "block_rates": {"port_scan": 0.88, "ddos_traffic": 0.64, "brute_force": 0.58, "data_exfiltration": 0.68},
        "traffic_reduction": 0.69,
    },
    "account_lockout": {
        "name": "Account Lockout Policy",
        "block_rates": {"brute_force": 0.91, "port_scan": 0.15, "ddos_traffic": 0.10, "data_exfiltration": 0.18},
        "traffic_reduction": 0.52,
    },
    "device_isolation": {
        "name": "Suspicious Device Isolation",
        "block_rates": {"data_exfiltration": 0.96, "brute_force": 0.94, "port_scan": 0.95, "ddos_traffic": 0.92},
        "traffic_reduction": 0.94,
    },
    "connection_restriction": {
        "name": "Connection Restrictions",
        "block_rates": {"port_scan": 0.80, "data_exfiltration": 0.76, "brute_force": 0.68, "ddos_traffic": 0.58},
        "traffic_reduction": 0.68,
    },
    "traffic_filtering": {
        "name": "Deep Traffic Filtering",
        "block_rates": {"ddos_traffic": 0.86, "data_exfiltration": 0.84, "port_scan": 0.72, "brute_force": 0.62},
        "traffic_reduction": 0.80,
    },
}


def compute_tick_telemetry(
    attack_type: str,
    intensity: str,
    tick_index: int,
    total_ticks: int,
    active_defences: List[str],
    device_isolated: bool = False,
    seed: Optional[int] = None,
) -> Dict[str, Any]:
    """Deterministically generate one simulation tick's telemetry and defense mitigation effect."""
    rng = random.Random(seed if seed is not None else None)
    mult = INTENSITY_MULTIPLIER.get(intensity, 1.0)
    wave = 0.85 + 0.30 * math.sin((tick_index + 1) / max(total_ticks, 1) * math.pi)

    # Raw unmitigated attack telemetry by scenario
    if attack_type == "brute_force":
        base_requests = int(round(48 * mult * wave + rng.uniform(-4, 6)))
        packet_rate = round(230 * mult * wave + rng.uniform(-15, 25), 1)
        failed_logins = int(round(36 * mult * wave + rng.uniform(0, 8)))
        conn_freq = round(68 * mult * wave + rng.uniform(-5, 9), 1)
        unusual_ports = rng.randint(1, 2)
        data_mb = round(11.0 * mult + rng.uniform(0, 3), 2)
        session_freq = round(78 * mult * wave, 1)
        behavior_dev = round(min(97.0, 58.0 * mult * wave), 1)
        target_port = 22 if tick_index % 2 == 0 else 443
    elif attack_type == "port_scan":
        base_requests = int(round(72 * mult * wave + rng.uniform(-5, 8)))
        packet_rate = round(460 * mult * wave + rng.uniform(-25, 45), 1)
        failed_logins = rng.randint(0, 2)
        conn_freq = round(155 * mult * wave + rng.uniform(-10, 15), 1)
        unusual_ports = int(round(32 * mult * wave + rng.randint(2, 8)))
        data_mb = round(6.2 * mult + rng.uniform(0, 2), 2)
        session_freq = round(42 * mult * wave, 1)
        behavior_dev = round(min(96.0, 62.0 * mult * wave), 1)
        ports = ATTACK_CATALOG["port_scan"]["ports"]
        target_port = ports[tick_index % len(ports)]
    elif attack_type == "ddos_traffic":
        base_requests = int(round(420 * mult * wave + rng.uniform(-20, 40)))
        packet_rate = round(3950 * mult * wave + rng.uniform(-180, 320), 1)
        failed_logins = rng.randint(1, 4)
        conn_freq = round(880 * mult * wave + rng.uniform(-40, 70), 1)
        unusual_ports = rng.randint(1, 4)
        data_mb = round(295 * mult * wave + rng.uniform(-15, 25), 2)
        session_freq = round(450 * mult * wave, 1)
        behavior_dev = round(min(99.0, 78.0 * mult * wave), 1)
        target_port = 80 if tick_index % 2 == 0 else 443
    else:  # data_exfiltration
        base_requests = int(round(58 * mult * wave + rng.uniform(-4, 6)))
        packet_rate = round(720 * mult * wave + rng.uniform(-35, 55), 1)
        failed_logins = rng.randint(0, 2)
        conn_freq = round(46 * mult * wave + rng.uniform(-4, 6), 1)
        unusual_ports = rng.randint(3, 8)
        data_mb = round(580 * mult * wave + rng.uniform(-30, 50), 2)
        session_freq = round(26 * mult * wave, 1)
        behavior_dev = round(min(98.0, 69.0 * mult * wave), 1)
        target_port = 8443

    # Apply active defences (multiplicative residual pass-through)
    eff_defences = list(active_defences)
    if device_isolated and "device_isolation" not in eff_defences:
        eff_defences.append("device_isolation")

    pass_through = 1.0
    for def_key in eff_defences:
        def_info = DEFENCE_CATALOG.get(def_key)
        if def_info:
            block_rate = def_info["block_rates"].get(attack_type, 0.4)
            pass_through *= (1.0 - block_rate)

    pass_through = max(0.03, min(1.0, pass_through))
    blocked_factor = 1.0 - pass_through

    blocked_requests = int(round(base_requests * blocked_factor))
    allowed_requests = max(0, base_requests - blocked_requests)

    effective_packet_rate = round(max(24.0, packet_rate * pass_through + 24.0 * blocked_factor), 1)
    effective_failed_logins = int(round(failed_logins * pass_through))
    effective_conn_freq = round(max(8.0, conn_freq * pass_through + 6.0), 1)
    effective_ports = int(round(unusual_ports * pass_through))
    effective_data_mb = round(max(2.5, data_mb * pass_through + 2.0), 2)
    effective_session_freq = round(max(5.0, session_freq * pass_through + 4.0), 1)
    effective_deviation = round(max(4.0, behavior_dev * pass_through + (4.0 if blocked_factor > 0.5 else 0.0)), 1)

    # Server load calculation from effective packet rate & connection frequency
    server_load = round(
        min(99.5, 16.0 + (effective_packet_rate / 55.0) + (effective_conn_freq / 28.0) + (effective_data_mb / 22.0)),
        1,
    )

    return {
        "total_requests": base_requests,
        "blocked_requests": blocked_requests,
        "allowed_requests": allowed_requests,
        "raw_packet_rate": packet_rate,
        "raw_server_load": round(
            min(99.5, 16.0 + (packet_rate / 55.0) + (conn_freq / 28.0) + (data_mb / 22.0)), 1
        ),
        "target_port": target_port,
        "features": {
            "packet_rate": effective_packet_rate,
            "failed_login_count": effective_failed_logins,
            "connection_frequency": effective_conn_freq,
            "unusual_port_count": effective_ports,
            "data_transfer_mb": effective_data_mb,
            "session_frequency": effective_session_freq,
            "behavior_deviation": effective_deviation,
        },
        "server_load_pct": server_load,
        "block_ratio": round(blocked_factor, 4),
    }


class SimulationRunner:
    """Manages asynchronous background attack simulations inside the virtual environment."""

    def __init__(self) -> None:
        self._tasks: Dict[int, asyncio.Task] = {}
        self._control: Dict[int, str] = {}  # "running", "paused", "stopped"

    def is_active(self, sim_id: int) -> bool:
        task = self._tasks.get(sim_id)
        return task is not None and not task.done()

    def start(self, sim_id: int) -> None:
        self._control[sim_id] = "running"
        if not self.is_active(sim_id):
            self._tasks[sim_id] = asyncio.create_task(self._run_loop(sim_id))

    def pause(self, sim_id: int) -> None:
        if sim_id in self._control:
            self._control[sim_id] = "paused"

    def resume(self, sim_id: int) -> None:
        if sim_id in self._control:
            self._control[sim_id] = "running"

    def stop(self, sim_id: int) -> None:
        self._control[sim_id] = "stopped"

    async def _run_loop(self, sim_id: int) -> None:
        engine = get_threat_engine()
        tick = 0

        try:
            while True:
                ctrl = self._control.get(sim_id, "stopped")
                if ctrl == "stopped":
                    self._finalize_session(sim_id, final_status="stopped")
                    await ws_manager.broadcast({"type": "simulation_stopped", "simulation_id": sim_id})
                    break

                if ctrl == "paused":
                    db = SessionLocal()
                    try:
                        sim = db.query(SimulationSession).filter(SimulationSession.id == sim_id).first()
                        if sim and sim.status != "paused":
                            sim.status = "paused"
                            db.commit()
                    finally:
                        db.close()
                    await ws_manager.broadcast({"type": "simulation_paused", "simulation_id": sim_id})
                    await asyncio.sleep(0.6)
                    continue

                db = SessionLocal()
                try:
                    sim = db.query(SimulationSession).filter(SimulationSession.id == sim_id).first()
                    if not sim:
                        break
                    if tick >= sim.duration_seconds:
                        self._finalize_session_in_db(db, sim, "completed")
                        await ws_manager.broadcast(
                            {
                                "type": "simulation_completed",
                                "simulation_id": sim.id,
                                "results_summary": sim.results_summary,
                            }
                        )
                        break

                    if sim.status != "running":
                        sim.status = "running"

                    target_device = (
                        db.query(VirtualDevice).filter(VirtualDevice.id == sim.target_device_id).first()
                        if sim.target_device_id
                        else None
                    )
                    devices = db.query(VirtualDevice).filter(VirtualDevice.network_id == sim.network_id).all()
                    connections = (
                        db.query(NetworkConnection)
                        .filter(NetworkConnection.network_id == sim.network_id)
                        .all()
                    )

                    attack_path = (
                        find_virtual_attack_path(devices, connections, target_device.id)
                        if target_device
                        else []
                    )

                    tick_data = compute_tick_telemetry(
                        attack_type=sim.attack_type,
                        intensity=sim.intensity,
                        tick_index=tick,
                        total_ticks=sim.duration_seconds,
                        active_defences=sim.active_defences or [],
                        device_isolated=(target_device.status == "isolated" if target_device else False),
                    )
                    features = tick_data["features"]
                    ai_result = engine.analyze(features)

                    # Record NetworkMetric
                    metric = NetworkMetric(
                        network_id=sim.network_id,
                        simulation_id=sim.id,
                        packet_rate=features["packet_rate"],
                        failed_login_count=features["failed_login_count"],
                        connection_frequency=features["connection_frequency"],
                        unusual_port_count=features["unusual_port_count"],
                        data_transfer_mb=features["data_transfer_mb"],
                        session_frequency=features["session_frequency"],
                        behavior_deviation=features["behavior_deviation"],
                        server_load_pct=tick_data["server_load_pct"],
                        is_demo=False,
                    )
                    db.add(metric)

                    # Record AttackEvent
                    src_ip = ATTACK_CATALOG.get(sim.attack_type, {}).get("source_ip", "198.51.100.50")
                    blocked_flag = tick_data["blocked_requests"] > tick_data["allowed_requests"]
                    target_label = f"{target_device.name} ({target_device.ip_address})" if target_device else "Virtual Subnet"
                    log_msg = (
                        f"[Tick {tick + 1}/{sim.duration_seconds}] {sim.attack_name} -> {target_label} "
                        f"port {tick_data['target_port']} | {features['packet_rate']:.0f} pkt/s | "
                        f"Blocked {tick_data['blocked_requests']}/{tick_data['total_requests']} | "
                        f"Risk {ai_result['risk_score']:.1f} ({ai_result['severity']})"
                    )
                    event = AttackEvent(
                        simulation_id=sim.id,
                        target_device_id=target_device.id if target_device else None,
                        event_type=sim.attack_type,
                        source_virtual_ip=src_ip,
                        target_port=tick_data["target_port"],
                        packet_rate=features["packet_rate"],
                        failed_logins=features["failed_login_count"],
                        data_volume_mb=features["data_transfer_mb"],
                        blocked=blocked_flag,
                        message=log_msg,
                    )
                    db.add(event)

                    # Update VirtualDevice live telemetry & risk status
                    if target_device:
                        target_device.packet_rate = features["packet_rate"]
                        target_device.bandwidth_mbps = round(features["data_transfer_mb"] * 0.45 + 8.0, 2)
                        target_device.cpu_load = tick_data["server_load_pct"]
                        target_device.risk_score = ai_result["risk_score"]
                        if target_device.status != "isolated":
                            target_device.status = "suspicious" if ai_result["risk_score"] >= 45.0 else "normal"

                    # Persist DetectedAnomaly on first anomalous tick or every 4 ticks
                    if ai_result["is_anomalous"] and (tick == 0 or tick % 4 == 0):
                        anomaly = DetectedAnomaly(
                            threat_uid=f"THR-{uuid.uuid4().hex[:8].upper()}",
                            network_id=sim.network_id,
                            simulation_id=sim.id,
                            device_id=target_device.id if target_device else None,
                            is_anomalous=ai_result["is_anomalous"],
                            predicted_category=ai_result["predicted_category"],
                            risk_score=ai_result["risk_score"],
                            severity=ai_result["severity"],
                            anomaly_score=ai_result["anomaly_score"],
                            classifier_confidence=ai_result["classifier_confidence"],
                            feature_snapshot=ai_result["feature_snapshot"],
                            explanation=ai_result["explanation"],
                            recommended_action=ai_result["recommended_action"],
                            status="open",
                            is_demo=False,
                        )
                        db.add(anomaly)

                    # Update simulation aggregates
                    sim.total_requests += tick_data["total_requests"]
                    sim.blocked_requests += tick_data["blocked_requests"]
                    sim.peak_packet_rate = max(sim.peak_packet_rate, features["packet_rate"])
                    sim.peak_server_load = max(sim.peak_server_load, tick_data["server_load_pct"])
                    prev_avg = sim.avg_risk_score or 0.0
                    sim.avg_risk_score = round((prev_avg * tick + ai_result["risk_score"]) / (tick + 1), 1)
                    sim.progress_pct = round(((tick + 1) / sim.duration_seconds) * 100.0, 1)

                    existing_logs = list(sim.logs or [])
                    existing_logs.append(
                        {
                            "tick": tick + 1,
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "message": log_msg,
                            "risk_score": ai_result["risk_score"],
                            "severity": ai_result["severity"],
                            "blocked": blocked_flag,
                        }
                    )
                    sim.logs = existing_logs[-60:]
                    db.commit()

                    await ws_manager.broadcast(
                        {
                            "type": "simulation_tick",
                            "simulation_id": sim.id,
                            "network_id": sim.network_id,
                            "target_device_id": target_device.id if target_device else None,
                            "attack_path": attack_path,
                            "status": sim.status,
                            "progress_pct": sim.progress_pct,
                            "tick": tick + 1,
                            "duration_seconds": sim.duration_seconds,
                            "packet_rate": features["packet_rate"],
                            "server_load_pct": tick_data["server_load_pct"],
                            "risk_score": ai_result["risk_score"],
                            "severity": ai_result["severity"],
                            "predicted_category": ai_result["predicted_category"],
                            "total_requests": sim.total_requests,
                            "blocked_requests": sim.blocked_requests,
                            "log_entry": existing_logs[-1],
                        }
                    )
                finally:
                    db.close()

                tick += 1
                await asyncio.sleep(1.0)
        except asyncio.CancelledError:
            self._finalize_session(sim_id, final_status="stopped")
        finally:
            self._control.pop(sim_id, None)

    def _finalize_session(self, sim_id: int, final_status: str) -> None:
        db = SessionLocal()
        try:
            sim = db.query(SimulationSession).filter(SimulationSession.id == sim_id).first()
            if sim:
                self._finalize_session_in_db(db, sim, final_status)
        finally:
            db.close()

    def _finalize_session_in_db(self, db: Session, sim: SimulationSession, final_status: str) -> None:
        sim.status = final_status
        sim.ended_at = datetime.now(timezone.utc)
        if final_status == "completed":
            sim.progress_pct = 100.0
        block_pct = round((sim.blocked_requests / sim.total_requests) * 100.0, 1) if sim.total_requests else 0.0
        sim.results_summary = {
            "final_status": final_status,
            "total_requests": sim.total_requests,
            "blocked_requests": sim.blocked_requests,
            "block_rate_pct": block_pct,
            "peak_packet_rate": sim.peak_packet_rate,
            "peak_server_load": sim.peak_server_load,
            "avg_risk_score": sim.avg_risk_score,
            "active_defences": sim.active_defences or [],
        }
        db.commit()


simulation_runner = SimulationRunner()


def evaluate_defence_comparison(
    attack_type: str,
    intensity: str,
    defence_type: str,
    baseline_sim: Optional[SimulationSession] = None,
    device_isolated: bool = False,
) -> Dict[str, Any]:
    """
    Runs a deterministic 8-tick virtual comparison (Baseline vs Defended) through the simulator and ML engine.
    Returns transparent before-and-after metrics grounded in actual simulation + model outputs.
    """
    engine = get_threat_engine()
    ticks = 8

    # Baseline pass (if baseline_sim is provided, incorporate its actual measurements or run matching baseline)
    base_packet_rates = []
    base_loads = []
    base_risks = []
    base_total_reqs = 0

    for idx in range(ticks):
        t = compute_tick_telemetry(
            attack_type=attack_type,
            intensity=intensity,
            tick_index=idx,
            total_ticks=ticks,
            active_defences=[],
            device_isolated=False,
            seed=1000 + idx,
        )
        ai_res = engine.analyze(t["features"])
        base_packet_rates.append(t["features"]["packet_rate"])
        base_loads.append(t["server_load_pct"])
        base_risks.append(ai_res["risk_score"])
        base_total_reqs += t["total_requests"]

    # Defended pass with selected defence active
    def_packet_rates = []
    def_loads = []
    def_risks = []
    def_total_reqs = 0
    def_blocked_reqs = 0

    for idx in range(ticks):
        t = compute_tick_telemetry(
            attack_type=attack_type,
            intensity=intensity,
            tick_index=idx,
            total_ticks=ticks,
            active_defences=[defence_type],
            device_isolated=(device_isolated or defence_type == "device_isolation"),
            seed=1000 + idx,
        )
        ai_res = engine.analyze(t["features"])
        def_packet_rates.append(t["features"]["packet_rate"])
        def_loads.append(t["server_load_pct"])
        def_risks.append(ai_res["risk_score"])
        def_total_reqs += t["total_requests"]
        def_blocked_reqs += t["blocked_requests"]

    orig_traffic = round(
        baseline_sim.peak_packet_rate if baseline_sim and baseline_sim.peak_packet_rate > 0 else max(base_packet_rates),
        1,
    )
    def_traffic = round(max(def_packet_rates), 1)
    orig_load = round(
        baseline_sim.peak_server_load if baseline_sim and baseline_sim.peak_server_load > 0 else max(base_loads),
        1,
    )
    def_load = round(max(def_loads), 1)
    orig_risk = round(
        baseline_sim.avg_risk_score if baseline_sim and baseline_sim.avg_risk_score > 0 else (sum(base_risks) / len(base_risks)),
        1,
    )
    def_risk = round(sum(def_risks) / len(def_risks), 1)

    block_pct = (def_blocked_reqs / def_total_reqs) * 100.0 if def_total_reqs > 0 else 0.0
    risk_drop_pct = ((orig_risk - def_risk) / orig_risk) * 100.0 if orig_risk > 0 else 0.0
    traffic_drop_pct = ((orig_traffic - def_traffic) / orig_traffic) * 100.0 if orig_traffic > 0 else 0.0

    effectiveness = round(max(0.0, min(99.0, 0.45 * block_pct + 0.35 * max(0.0, risk_drop_pct) + 0.20 * max(0.0, traffic_drop_pct))), 1)
    security_improvement = round(max(0.0, orig_risk - def_risk), 1)
    remaining_suspicious = round(max(0.0, 100.0 - block_pct), 1)

    if effectiveness >= 65.0 and def_risk < orig_risk:
        verdict = "Effective Mitigation Verified"
    elif effectiveness >= 35.0:
        verdict = "Partial Mitigation — Additional Controls Recommended"
    else:
        verdict = "Minimal Impact for This Attack Vector"

    def_name = DEFENCE_CATALOG.get(defence_type, {}).get("name", defence_type)
    notes = (
        f"Tested '{def_name}' against {ATTACK_CATALOG.get(attack_type, {}).get('name', attack_type)} ({intensity} intensity). "
        f"Blocked {def_blocked_reqs}/{def_total_reqs} simulated requests; risk score moved from {orig_risk} to {def_risk}."
    )

    return {
        "defence_name": def_name,
        "original_traffic_level": orig_traffic,
        "defended_traffic_level": def_traffic,
        "blocked_requests": def_blocked_reqs,
        "total_requests": def_total_reqs,
        "remaining_suspicious_activity": remaining_suspicious,
        "original_server_load": orig_load,
        "defended_server_load": def_load,
        "original_risk_score": orig_risk,
        "defended_risk_score": def_risk,
        "effectiveness_pct": effectiveness,
        "security_improvement_pct": security_improvement,
        "verdict": verdict,
        "notes": notes,
    }
