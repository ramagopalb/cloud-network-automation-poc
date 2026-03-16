"""Network monitoring - flow log analysis, anomaly detection, health dashboards."""

import statistics
from datetime import datetime
from typing import Dict, List, Optional


class NetworkMonitor:
    """Analyses VPC Flow Logs and monitors network health."""

    # Thresholds for anomaly detection
    ANOMALY_THRESHOLDS = {
        "packets_per_second_max": 10000,
        "bytes_per_second_max": 1_000_000_000,  # 1 Gbps
        "rejected_ratio_max": 0.3,
        "unique_ports_max": 100,
    }

    def __init__(self):
        self.flow_logs: List[Dict] = []
        self.alerts: List[Dict] = []

    # ------------------------------------------------------------------
    # Flow log ingestion
    # ------------------------------------------------------------------

    def ingest_flow_log(self, record: Dict) -> None:
        """Ingest a single VPC Flow Log record.

        Expected fields: src_addr, dst_addr, src_port, dst_port,
        protocol, packets, bytes, action (ACCEPT/REJECT), timestamp.
        """
        required = {"src_addr", "dst_addr", "src_port", "dst_port", "protocol", "packets", "bytes", "action"}
        missing = required - set(record.keys())
        if missing:
            raise ValueError(f"Missing fields: {missing}")
        self.flow_logs.append(record)

    def ingest_bulk(self, records: List[Dict]) -> int:
        """Ingest multiple flow log records. Returns count ingested."""
        for r in records:
            self.ingest_flow_log(r)
        return len(records)

    # ------------------------------------------------------------------
    # Anomaly detection
    # ------------------------------------------------------------------

    def detect_anomalies(self) -> List[Dict]:
        """Scan flow logs for anomalous traffic patterns."""
        anomalies: List[Dict] = []

        # Group by source IP
        src_stats: Dict[str, Dict] = {}
        for log in self.flow_logs:
            src = log["src_addr"]
            if src not in src_stats:
                src_stats[src] = {"packets": 0, "bytes": 0, "rejected": 0, "total": 0, "ports": set()}
            src_stats[src]["packets"] += log["packets"]
            src_stats[src]["bytes"] += log["bytes"]
            src_stats[src]["total"] += 1
            src_stats[src]["ports"].add(log["dst_port"])
            if log["action"] == "REJECT":
                src_stats[src]["rejected"] += 1

        for src, stats in src_stats.items():
            # High packet rate
            if stats["packets"] > self.ANOMALY_THRESHOLDS["packets_per_second_max"]:
                anomalies.append({
                    "type": "high_packet_rate",
                    "source": src,
                    "value": stats["packets"],
                    "threshold": self.ANOMALY_THRESHOLDS["packets_per_second_max"],
                    "severity": "HIGH",
                })

            # High reject ratio (possible port scan)
            if stats["total"] > 10:
                ratio = stats["rejected"] / stats["total"]
                if ratio > self.ANOMALY_THRESHOLDS["rejected_ratio_max"]:
                    anomalies.append({
                        "type": "high_reject_ratio",
                        "source": src,
                        "value": round(ratio, 3),
                        "threshold": self.ANOMALY_THRESHOLDS["rejected_ratio_max"],
                        "severity": "MEDIUM",
                    })

            # Port scan detection
            if len(stats["ports"]) > self.ANOMALY_THRESHOLDS["unique_ports_max"]:
                anomalies.append({
                    "type": "port_scan_suspected",
                    "source": src,
                    "unique_ports": len(stats["ports"]),
                    "threshold": self.ANOMALY_THRESHOLDS["unique_ports_max"],
                    "severity": "HIGH",
                })

        # Store as alerts
        for a in anomalies:
            self._raise_alert(a)

        return anomalies

    # ------------------------------------------------------------------
    # Performance metrics
    # ------------------------------------------------------------------

    def calculate_metrics(self) -> Dict:
        """Calculate network performance metrics from flow logs."""
        if not self.flow_logs:
            return {"total_flows": 0}

        total_packets = sum(l["packets"] for l in self.flow_logs)
        total_bytes = sum(l["bytes"] for l in self.flow_logs)
        accepted = sum(1 for l in self.flow_logs if l["action"] == "ACCEPT")
        rejected = sum(1 for l in self.flow_logs if l["action"] == "REJECT")
        bytes_list = [l["bytes"] for l in self.flow_logs]

        return {
            "total_flows": len(self.flow_logs),
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "accepted_flows": accepted,
            "rejected_flows": rejected,
            "acceptance_rate": round(accepted / len(self.flow_logs), 3) if self.flow_logs else 0,
            "avg_bytes_per_flow": round(statistics.mean(bytes_list), 2),
            "median_bytes_per_flow": round(statistics.median(bytes_list), 2),
            "top_talkers": self._top_talkers(5),
        }

    def _top_talkers(self, n: int) -> List[Dict]:
        """Identify the top-N source IPs by bytes transferred."""
        src_bytes: Dict[str, int] = {}
        for log in self.flow_logs:
            src_bytes[log["src_addr"]] = src_bytes.get(log["src_addr"], 0) + log["bytes"]
        sorted_srcs = sorted(src_bytes.items(), key=lambda x: x[1], reverse=True)
        return [{"source": s, "bytes": b} for s, b in sorted_srcs[:n]]

    # ------------------------------------------------------------------
    # Health dashboard
    # ------------------------------------------------------------------

    def generate_health_dashboard(self) -> Dict:
        """Generate a network health dashboard summary."""
        metrics = self.calculate_metrics()
        anomalies = self.detect_anomalies()

        high_sev = sum(1 for a in anomalies if a.get("severity") == "HIGH")
        health = "HEALTHY" if high_sev == 0 else "DEGRADED" if high_sev < 3 else "CRITICAL"

        return {
            "timestamp": datetime.utcnow().isoformat(),
            "health_status": health,
            "metrics": metrics,
            "anomaly_count": len(anomalies),
            "high_severity_anomalies": high_sev,
            "active_alerts": len(self.alerts),
        }

    # ------------------------------------------------------------------
    # Alerting
    # ------------------------------------------------------------------

    def _raise_alert(self, anomaly: Dict) -> None:
        """Create an alert from an anomaly."""
        alert = {
            "timestamp": datetime.utcnow().isoformat(),
            "type": anomaly["type"],
            "severity": anomaly.get("severity", "INFO"),
            "source": anomaly.get("source", "unknown"),
            "details": anomaly,
        }
        self.alerts.append(alert)

    def get_alerts(self, severity: Optional[str] = None) -> List[Dict]:
        """Return alerts, optionally filtered by severity."""
        if severity is None:
            return self.alerts
        return [a for a in self.alerts if a["severity"] == severity]
