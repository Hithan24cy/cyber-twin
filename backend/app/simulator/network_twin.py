from __future__ import annotations

from typing import Any, Dict, List

import networkx as nx

from app.models.entities import NetworkConnection, VirtualDevice


def build_network_graph(
    devices: List[VirtualDevice],
    connections: List[NetworkConnection],
) -> nx.Graph:
    """Construct an in-memory NetworkX graph representing the virtual twin topology."""
    graph = nx.Graph()
    for dev in devices:
        graph.add_node(
            dev.id,
            uid=dev.device_uid,
            name=dev.name,
            device_type=dev.device_type,
            ip_address=dev.ip_address,
            status=dev.status,
            risk_score=dev.risk_score,
        )

    for conn in connections:
        if conn.source_device_id in graph.nodes and conn.target_device_id in graph.nodes:
            src_status = graph.nodes[conn.source_device_id].get("status", "normal")
            tgt_status = graph.nodes[conn.target_device_id].get("status", "normal")
            effective_status = (
                "blocked"
                if conn.status == "blocked" or src_status == "isolated" or tgt_status == "isolated"
                else conn.status
            )
            graph.add_edge(
                conn.source_device_id,
                conn.target_device_id,
                connection_id=conn.id,
                link_type=conn.link_type,
                bandwidth_limit_mbps=conn.bandwidth_limit_mbps,
                latency_ms=conn.latency_ms,
                status=effective_status,
            )
    return graph


def compute_graph_stats(
    devices: List[VirtualDevice],
    connections: List[NetworkConnection],
) -> Dict[str, Any]:
    graph = build_network_graph(devices, connections)
    active_edges = [
        (u, v) for u, v, data in graph.edges(data=True) if data.get("status") != "blocked"
    ]
    active_graph = nx.Graph()
    active_graph.add_nodes_from(graph.nodes(data=True))
    active_graph.add_edges_from(active_edges)

    node_count = graph.number_of_nodes()
    edge_count = graph.number_of_edges()
    connected_components = nx.number_connected_components(active_graph) if node_count > 0 else 0

    centrality: Dict[str, float] = {}
    if node_count > 1 and active_graph.number_of_edges() > 0:
        betweenness = nx.betweenness_centrality(active_graph)
        for node_id, score in betweenness.items():
            name = graph.nodes[node_id].get("name", str(node_id))
            centrality[name] = round(float(score), 3)

    isolated_count = sum(1 for d in devices if d.status == "isolated")
    suspicious_count = sum(1 for d in devices if d.status == "suspicious")
    normal_count = sum(1 for d in devices if d.status == "normal")

    return {
        "total_nodes": node_count,
        "total_links": edge_count,
        "active_links": len(active_edges),
        "connected_components": connected_components,
        "normal_devices": normal_count,
        "suspicious_devices": suspicious_count,
        "isolated_devices": isolated_count,
        "chokepoint_centrality": centrality,
    }


def find_virtual_attack_path(
    devices: List[VirtualDevice],
    connections: List[NetworkConnection],
    target_device_id: int,
) -> List[int]:
    """Compute a path from perimeter gateway/router to target device over active links."""
    graph = build_network_graph(devices, connections)
    active_graph = nx.Graph()
    active_graph.add_nodes_from(graph.nodes(data=True))
    for u, v, data in graph.edges(data=True):
        if data.get("status") != "blocked":
            active_graph.add_edge(u, v)

    entry_nodes = [
        d.id for d in devices if d.device_type in {"gateway", "router", "firewall"} and d.status != "isolated"
    ]
    for entry in entry_nodes:
        if entry == target_device_id:
            return [entry]
        if entry in active_graph and target_device_id in active_graph:
            try:
                return nx.shortest_path(active_graph, source=entry, target=target_device_id)
            except nx.NetworkXNoPath:
                continue
    return [target_device_id]
