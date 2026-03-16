"""Tests for TerraformNetworkGenerator."""

import pytest
from cloud_network.terraform_generator import TerraformNetworkGenerator


class TestTerraformNetworkGenerator:
    def setup_method(self):
        self.gen = TerraformNetworkGenerator(provider="aws", region="eu-west-2")

    def test_generate_vpc(self):
        hcl = self.gen.generate_vpc("prod-vpc", "10.0.0.0/16")
        assert 'resource "aws_vpc"' in hcl
        assert "10.0.0.0/16" in hcl
        assert "enable_dns_support" in hcl

    def test_generate_security_group_with_rules(self):
        rules = [{"from_port": 443, "to_port": 443, "source": "10.0.0.0/16"}]
        hcl = self.gen.generate_security_group(
            "web-sg", "prod-vpc", "Web servers", ingress_rules=rules
        )
        assert 'resource "aws_security_group"' in hcl
        assert "443" in hcl

    def test_generate_transit_gateway(self):
        hcl = self.gen.generate_transit_gateway("main-tgw", asn=65000)
        assert 'resource "aws_ec2_transit_gateway"' in hcl
        assert "65000" in hcl

    def test_validate_configuration_clean(self):
        self.gen.generate_vpc("vpc1", "10.0.0.0/16")
        result = self.gen.validate_configuration()
        assert result["valid"] is True
        assert result["total_resources"] == 1

    def test_validate_detects_public_ip_warning(self):
        self.gen.generate_subnet("pub-sub", "vpc1", "10.0.1.0/24", "eu-west-2a", public=True)
        result = self.gen.validate_configuration()
        info_issues = [i for i in result["issues"] if i["severity"] == "INFO"]
        assert len(info_issues) >= 1

    def test_export_all(self):
        self.gen.generate_vpc("vpc1", "10.0.0.0/16")
        self.gen.generate_subnet("sub1", "vpc1", "10.0.1.0/24", "eu-west-2a")
        output = self.gen.export_all()
        assert "aws_vpc" in output
        assert "aws_subnet" in output

    def test_multi_region_config(self):
        config = self.gen.generate_multi_region_config(["eu-west-2", "us-east-1"])
        assert 'region = "eu-west-2"' in config
        assert 'region = "us-east-1"' in config
        assert "alias" in config

    def test_export_as_yaml(self):
        self.gen.generate_vpc("vpc1", "10.0.0.0/16")
        yml = self.gen.export_as_yaml()
        assert "aws_vpc" in yml
        assert "vpc1" in yml
