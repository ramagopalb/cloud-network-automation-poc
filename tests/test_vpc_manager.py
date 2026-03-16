"""Tests for VPCManager."""

import pytest
from cloud_network.vpc_manager import VPCManager


class TestVPCManager:
    def setup_method(self):
        self.mgr = VPCManager(region="eu-west-2", az_count=3)

    def test_validate_cidr_valid(self):
        assert VPCManager.validate_cidr("10.0.0.0/16") is True
        assert VPCManager.validate_cidr("172.16.0.0/12") is True

    def test_validate_cidr_invalid(self):
        assert VPCManager.validate_cidr("999.999.999.999/8") is False
        assert VPCManager.validate_cidr("not-a-cidr") is False

    def test_cidrs_overlap(self):
        assert VPCManager.cidrs_overlap("10.0.0.0/16", "10.0.1.0/24") is True
        assert VPCManager.cidrs_overlap("10.0.0.0/16", "172.16.0.0/16") is False

    def test_design_vpc_creates_subnets(self):
        vpc = self.mgr.design_vpc("prod-vpc", "10.0.0.0/16")
        # 3 tiers * 3 AZs = 9 subnets
        assert len(vpc["subnets"]) == 9
        tiers = {s["tier"] for s in vpc["subnets"]}
        assert tiers == {"public", "private", "isolated"}

    def test_design_vpc_overlap_rejected(self):
        self.mgr.design_vpc("vpc-a", "10.0.0.0/16")
        with pytest.raises(ValueError, match="overlaps"):
            self.mgr.design_vpc("vpc-b", "10.0.128.0/17")

    def test_route_tables_have_correct_targets(self):
        vpc = self.mgr.design_vpc("prod-vpc", "10.1.0.0/16")
        rt_map = {rt["tier"]: rt["routes"] for rt in vpc["route_tables"]}
        # Public tier has igw
        pub_targets = [r["target"] for r in rt_map["public"]]
        assert "igw" in pub_targets
        # Private tier has nat-gw
        priv_targets = [r["target"] for r in rt_map["private"]]
        assert "nat-gw" in priv_targets

    def test_to_terraform_vars(self):
        vpc = self.mgr.design_vpc("tf-vpc", "10.2.0.0/16")
        tf = self.mgr.to_terraform_vars(vpc)
        assert tf["vpc_name"] == "tf-vpc"
        assert len(tf["public_subnets"]) == 3
