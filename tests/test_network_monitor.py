"""Tests for NetworkMonitor."""

import pytest
from cloud_network.network_monitor import NetworkMonitor


def _make_flow(src="10.0.1.5", dst="10.0.2.10", src_port=12345, dst_port=443,
               protocol="tcp", packets=100, bytes_=5000, action="ACCEPT"):
    return {
        "src_addr": src, "dst_addr": dst, "src_port": src_port,
        "dst_port": dst_port, "protocol": protocol,
        "packets": packets, "bytes": bytes_, "action": action,
    }


class TestNetworkMonitor:
    def setup_method(self):
        self.mon = NetworkMonitor()

    def test_ingest_flow_log(self):
        self.mon.ingest_flow_log(_make_flow())
        assert len(self.mon.flow_logs) == 1

    def test_ingest_missing_fields(self):
        with pytest.raises(ValueError, match="Missing fields"):
            self.mon.ingest_flow_log({"src_addr": "1.2.3.4"})

    def test_calculate_metrics(self):
        self.mon.ingest_bulk([_make_flow() for _ in range(10)])
        metrics = self.mon.calculate_metrics()
        assert metrics["total_flows"] == 10
        assert metrics["total_packets"] == 1000
        assert metrics["acceptance_rate"] == 1.0

    def test_detect_anomaly_high_packet_rate(self):
        # Single source with very high packets
        self.mon.ingest_flow_log(_make_flow(packets=15000))
        anomalies = self.mon.detect_anomalies()
        types = [a["type"] for a in anomalies]
        assert "high_packet_rate" in types

    def test_detect_anomaly_high_reject_ratio(self):
        # 15 rejected out of 20 total
        for _ in range(15):
            self.mon.ingest_flow_log(_make_flow(action="REJECT"))
        for _ in range(5):
            self.mon.ingest_flow_log(_make_flow(action="ACCEPT"))
        anomalies = self.mon.detect_anomalies()
        types = [a["type"] for a in anomalies]
        assert "high_reject_ratio" in types

    def test_health_dashboard_healthy(self):
        self.mon.ingest_bulk([_make_flow() for _ in range(5)])
        dash = self.mon.generate_health_dashboard()
        assert dash["health_status"] == "HEALTHY"
        assert dash["anomaly_count"] == 0

    def test_alerts_raised_on_anomaly(self):
        self.mon.ingest_flow_log(_make_flow(packets=20000))
        self.mon.detect_anomalies()
        alerts = self.mon.get_alerts(severity="HIGH")
        assert len(alerts) >= 1
