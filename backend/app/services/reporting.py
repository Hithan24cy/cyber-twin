from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import (
    DefenceTest,
    DetectedAnomaly,
    NetworkConnection,
    SecurityReport,
    SimulationSession,
    VirtualDevice,
    VirtualNetwork,
)


def gather_report_data(db: Session, network_id: int | None) -> Dict[str, Any]:
    network = (
        db.query(VirtualNetwork).filter(VirtualNetwork.id == network_id).first()
        if network_id
        else db.query(VirtualNetwork).filter(VirtualNetwork.is_active.is_(True)).first()
    )
    if not network:
        network = db.query(VirtualNetwork).first()

    net_id = network.id if network else None
    devices = db.query(VirtualDevice).filter(VirtualDevice.network_id == net_id).all() if net_id else []
    connections = db.query(NetworkConnection).filter(NetworkConnection.network_id == net_id).all() if net_id else []
    simulations = (
        db.query(SimulationSession)
        .filter(SimulationSession.network_id == net_id)
        .order_by(SimulationSession.created_at.desc())
        .limit(20)
        .all()
        if net_id
        else []
    )
    anomalies = (
        db.query(DetectedAnomaly)
        .filter(DetectedAnomaly.network_id == net_id)
        .order_by(DetectedAnomaly.detected_at.desc())
        .limit(25)
        .all()
        if net_id
        else []
    )
    defences = (
        db.query(DefenceTest)
        .filter(DefenceTest.network_id == net_id)
        .order_by(DefenceTest.tested_at.desc())
        .limit(20)
        .all()
        if net_id
        else []
    )

    avg_risk = round(sum(d.risk_score for d in devices) / len(devices), 1) if devices else 0.0
    max_risk = round(max((d.risk_score for d in devices), default=0.0), 1)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "network": {
            "id": network.id if network else None,
            "name": network.name if network else "N/A",
            "subnet_cidr": network.subnet_cidr if network else "192.0.2.0/24",
            "device_count": len(devices),
            "connection_count": len(connections),
            "average_risk_score": avg_risk,
            "peak_device_risk": max_risk,
        },
        "devices": [
            {
                "uid": d.device_uid,
                "name": d.name,
                "type": d.device_type,
                "ip": d.ip_address,
                "status": d.status,
                "risk_score": d.risk_score,
                "packet_rate": d.packet_rate,
            }
            for d in devices
        ],
        "simulations": [
            {
                "uid": s.session_uid,
                "attack_name": s.attack_name,
                "attack_type": s.attack_type,
                "intensity": s.intensity,
                "status": s.status,
                "total_requests": s.total_requests,
                "blocked_requests": s.blocked_requests,
                "avg_risk_score": s.avg_risk_score,
                "is_demo": s.is_demo,
            }
            for s in simulations
        ],
        "anomalies": [
            {
                "uid": a.threat_uid,
                "category": a.predicted_category,
                "risk_score": a.risk_score,
                "severity": a.severity,
                "anomaly_score": a.anomaly_score,
                "confidence": a.classifier_confidence,
                "status": a.status,
                "explanation": a.explanation,
                "recommended_action": a.recommended_action,
                "detected_at": a.detected_at.isoformat() if a.detected_at else "",
                "is_demo": a.is_demo,
            }
            for a in anomalies
        ],
        "defences": [
            {
                "uid": df.test_uid,
                "defence_name": df.defence_name,
                "original_traffic": df.original_traffic_level,
                "defended_traffic": df.defended_traffic_level,
                "original_risk": df.original_risk_score,
                "defended_risk": df.defended_risk_score,
                "effectiveness_pct": df.effectiveness_pct,
                "verdict": df.verdict,
                "is_demo": df.is_demo,
            }
            for df in defences
        ],
    }


def _create_comparison_chart(defences: List[Dict[str, Any]], chart_path: Path) -> bool:
    if not defences:
        return False

    sample = defences[:5]
    labels = [d["defence_name"][:18] for d in sample]
    orig_risks = [d["original_risk"] for d in sample]
    def_risks = [d["defended_risk"] for d in sample]

    fig, ax = plt.subplots(figsize=(6.5, 2.8), dpi=140)
    x = range(len(labels))
    width = 0.35
    ax.bar([i - width / 2 for i in x], orig_risks, width, label="Before Defence", color="#EF4444")
    ax.bar([i + width / 2 for i in x], def_risks, width, label="After Defence", color="#00CCAA")
    ax.set_ylabel("Risk Score (0-100)")
    ax.set_title("Defence Validation: Risk Score Before vs After")
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels, fontsize=8, rotation=12)
    ax.set_ylim(0, 105)
    ax.legend(fontsize=8)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    plt.tight_layout()
    plt.savefig(chart_path)
    plt.close(fig)
    return True


def generate_security_report(
    db: Session,
    title: str,
    report_format: str,
    network_id: int | None,
    user_id: int | None,
) -> SecurityReport:
    settings = get_settings()
    report_uid = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    data = gather_report_data(db, network_id)

    ext = "csv" if report_format == "csv" else "pdf"
    filename = f"{report_uid}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.{ext}"
    file_path = settings.reports_dir / filename

    if ext == "csv":
        _write_csv_report(file_path, title, data)
    else:
        _write_pdf_report(file_path, title, data, settings.reports_dir / f"{report_uid}_chart.png")

    report = SecurityReport(
        report_uid=report_uid,
        title=title,
        network_id=data["network"]["id"],
        created_by_id=user_id,
        report_format=ext,
        file_path=str(file_path),
        summary_data={
            "network_name": data["network"]["name"],
            "devices": len(data["devices"]),
            "simulations": len(data["simulations"]),
            "anomalies": len(data["anomalies"]),
            "defence_tests": len(data["defences"]),
            "generated_at": data["generated_at"],
        },
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report


def _write_csv_report(file_path: Path, title: str, data: Dict[str, Any]) -> None:
    with open(file_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["CYBER TWIN SECURITY ASSESSMENT REPORT"])
        writer.writerow(["Title", title])
        writer.writerow(["Generated At (UTC)", data["generated_at"]])
        writer.writerow(["Virtual Network", data["network"]["name"], "Subnet", data["network"]["subnet_cidr"]])
        writer.writerow([])

        writer.writerow(["SECTION 1: VIRTUAL NETWORK DEVICES"])
        writer.writerow(["Device UID", "Name", "Type", "Virtual IP", "Status", "Risk Score", "Packet Rate (pkt/s)"])
        for d in data["devices"]:
            writer.writerow([d["uid"], d["name"], d["type"], d["ip"], d["status"], d["risk_score"], d["packet_rate"]])
        writer.writerow([])

        writer.writerow(["SECTION 2: ATTACK SIMULATIONS"])
        writer.writerow(["Session UID", "Attack Name", "Category", "Intensity", "Status", "Total Req", "Blocked Req", "Avg Risk", "Demo Flag"])
        for s in data["simulations"]:
            writer.writerow([
                s["uid"], s["attack_name"], s["attack_type"], s["intensity"], s["status"],
                s["total_requests"], s["blocked_requests"], s["avg_risk_score"], "DEMO DATA" if s["is_demo"] else "LIVE SIM",
            ])
        writer.writerow([])

        writer.writerow(["SECTION 3: AI/ML DETECTED ANOMALIES"])
        writer.writerow(["Threat UID", "Category", "Risk Score", "Severity", "Anomaly Score", "Classifier Confidence", "Status", "Recommended Action"])
        for a in data["anomalies"]:
            writer.writerow([
                a["uid"], a["category"], a["risk_score"], a["severity"],
                a["anomaly_score"], a["confidence"], a["status"], a["recommended_action"],
            ])
        writer.writerow([])

        writer.writerow(["SECTION 4: DEFENCE VALIDATION BEFORE VS AFTER"])
        writer.writerow(["Test UID", "Defence", "Orig Traffic", "Defended Traffic", "Orig Risk", "Defended Risk", "Effectiveness %", "Verdict"])
        for df in data["defences"]:
            writer.writerow([
                df["uid"], df["defence_name"], df["original_traffic"], df["defended_traffic"],
                df["original_risk"], df["defended_risk"], df["effectiveness_pct"], df["verdict"],
            ])


def _write_pdf_report(file_path: Path, title: str, data: Dict[str, Any], chart_path: Path) -> None:
    doc = SimpleDocTemplate(str(file_path), pagesize=letter, topMargin=0.6 * inch, bottomMargin=0.6 * inch)
    styles = getSampleStyleSheet()
    heading_style = ParagraphStyle(
        "CyberHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "CyberBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )

    story = [
        Paragraph(f"<b>CYBER TWIN — {title}</b>", styles["Title"]),
        Paragraph(
            f"Generated: {data['generated_at']} | Environment: Isolated Virtual Twin ({data['network']['subnet_cidr']})",
            body_style,
        ),
        Spacer(1, 10),
        Paragraph("1. Project & Network Topology Summary", heading_style),
        Paragraph(
            f"Network: <b>{data['network']['name']}</b> | Devices: <b>{data['network']['device_count']}</b> | "
            f"Links: <b>{data['network']['connection_count']}</b> | Avg Risk Score: <b>{data['network']['average_risk_score']}/100</b>",
            body_style,
        ),
        Spacer(1, 8),
    ]

    if data["devices"]:
        dev_rows = [["UID", "Device Name", "Type", "Virtual IP", "Status", "Risk"]]
        for d in data["devices"][:15]:
            dev_rows.append([d["uid"], d["name"][:22], d["type"], d["ip"], d["status"].upper(), f"{d['risk_score']:.1f}"])
        t = Table(dev_rows, colWidths=[0.9 * inch, 1.8 * inch, 1.1 * inch, 1.1 * inch, 0.9 * inch, 0.7 * inch])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E222B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#00FFCC")),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ]))
        story.extend([t, Spacer(1, 10)])

    story.append(Paragraph("2. Attack Scenarios Executed", heading_style))
    if data["simulations"]:
        sim_rows = [["Session", "Scenario", "Intensity", "Status", "Blocked / Total", "Avg Risk"]]
        for s in data["simulations"][:10]:
            sim_rows.append([
                s["uid"], s["attack_name"][:26], s["intensity"], s["status"],
                f"{s['blocked_requests']}/{s['total_requests']}", f"{s['avg_risk_score']:.1f}",
            ])
        st = Table(sim_rows, colWidths=[1.0 * inch, 2.0 * inch, 0.8 * inch, 0.9 * inch, 1.1 * inch, 0.7 * inch])
        st.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E222B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ]))
        story.extend([st, Spacer(1, 10)])
    else:
        story.append(Paragraph("No attack simulations recorded for this network yet.", body_style))

    story.append(Paragraph("3. AI/ML Detection & Risk Estimation Results", heading_style))
    if data["anomalies"]:
        anom_rows = [["Threat ID", "Category", "Severity", "Risk", "Confidence", "Status"]]
        for a in data["anomalies"][:10]:
            anom_rows.append([
                a["uid"], a["category"], a["severity"], f"{a['risk_score']:.1f}",
                f"{a['confidence'] * 100:.0f}%", a["status"],
            ])
        at = Table(anom_rows, colWidths=[1.1 * inch, 1.5 * inch, 0.9 * inch, 0.8 * inch, 1.0 * inch, 1.0 * inch])
        at.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E222B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ]))
        story.extend([at, Spacer(1, 10)])
    else:
        story.append(Paragraph("No anomalies recorded yet.", body_style))

    story.append(Paragraph("4. Defence Validation (Before vs After Comparison)", heading_style))
    if data["defences"]:
        def_rows = [["Defence", "Orig Risk", "Defended Risk", "Eff %", "Verdict"]]
        for df in data["defences"][:8]:
            def_rows.append([
                df["defence_name"][:24], f"{df['original_risk']:.1f}",
                f"{df['defended_risk']:.1f}", f"{df['effectiveness_pct']:.1f}%", df["verdict"][:26],
            ])
        dt = Table(def_rows, colWidths=[1.8 * inch, 0.85 * inch, 0.95 * inch, 0.8 * inch, 2.1 * inch])
        dt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E222B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ]))
        story.extend([dt, Spacer(1, 8)])

        if _create_comparison_chart(data["defences"], chart_path):
            story.extend([Image(str(chart_path), width=6.2 * inch, height=2.65 * inch), Spacer(1, 8)])
    else:
        story.append(Paragraph("No defence validation runs recorded yet.", body_style))

    story.extend([
        Spacer(1, 8),
        Paragraph("5. Conclusions, Limitations & Recommendations", heading_style),
        Paragraph(
            "CYBER TWIN estimates potential cyber risk from simulated virtual-twin telemetry using Isolation Forest "
            "anomaly detection and Random Forest classification. Statistical anomaly detection indicates elevated risk "
            "and is not definitive proof of compromise. Recommended actions: enforce rate limiting on public-facing "
            "virtual services, enable firewall port filtering, apply account lockout policies, and isolate high-risk nodes.",
            body_style,
        ),
    ])

    doc.build(story)
    if chart_path.exists():
        chart_path.unlink(missing_ok=True)
