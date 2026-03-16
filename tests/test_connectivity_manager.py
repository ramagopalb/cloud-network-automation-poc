"""Tests for ConnectivityManager."""

import pytest
from cloud_network.connectivity_manager import ConnectivityManager


class TestConnectivityManager:
    def setup_method(self):
        self.cm = ConnectivityManager()

    def test_plan_vpn_connection(self):
        vpn = self.cm.plan_vpn_connection(
            name="dc-to-aws",
            customer_gateway_ip="203.0.113.1",
            vpc_cidr="10.0.0.0/16",
            on_prem_cidr="192.168.0.0/16",
        )
        assert vpn["type"] == "site-to-site"
        assert len(vpn["tunnels"]) == 2
        assert vpn["encryption"] == "AES-256"

    def test_vpn_invalid_type(self):
        with pytest.raises(ValueError, match="Unsupported VPN type"):
            self.cm.plan_vpn_connection(
                name="bad", customer_gateway_ip="1.2.3.4",
                vpc_cidr="10.0.0.0/16", on_prem_cidr="192.168.0.0/16",
                vpn_type="point-to-point",
            )

    def test_transit_gateway_attach_vpc(self):
        self.cm.create_transit_gateway("main-tgw", asn=65000)
        att = self.cm.attach_vpc_to_transit_gateway("main-tgw", "prod-vpc", "10.0.0.0/16")
        assert att["vpc_name"] == "prod-vpc"

    def test_transit_gateway_not_found(self):
        with pytest.raises(ValueError, match="not found"):
            self.cm.attach_vpc_to_transit_gateway("no-tgw", "vpc", "10.0.0.0/16")

    def test_validate_hybrid_connectivity_passes(self):
        self.cm.plan_vpn_connection(
            name="vpn1", customer_gateway_ip="1.1.1.1",
            vpc_cidr="10.0.0.0/16", on_prem_cidr="192.168.0.0/16",
        )
        result = self.cm.validate_hybrid_connectivity(
            on_prem_cidrs=["192.168.0.0/16"],
            cloud_cidrs=["10.0.0.0/16"],
        )
        assert result["valid"] is True

    def test_validate_hybrid_connectivity_fails(self):
        result = self.cm.validate_hybrid_connectivity(
            on_prem_cidrs=["192.168.0.0/16"],
            cloud_cidrs=["10.0.0.0/16"],
        )
        assert result["valid"] is False
        assert "192.168.0.0/16" in result["missing_on_prem_routes"]

    def test_generate_topology_map(self):
        self.cm.plan_vpn_connection(
            name="vpn1", customer_gateway_ip="1.1.1.1",
            vpc_cidr="10.0.0.0/16", on_prem_cidr="192.168.0.0/16",
        )
        topo = self.cm.generate_topology_map()
        assert len(topo["nodes"]) >= 1
        assert len(topo["edges"]) >= 1
