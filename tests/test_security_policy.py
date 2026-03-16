"""Tests for NetworkSecurityPolicy."""

import pytest
from cloud_network.security_policy import NetworkSecurityPolicy


class TestNetworkSecurityPolicy:
    def setup_method(self):
        self.policy = NetworkSecurityPolicy(environment="production")

    def test_create_security_group(self):
        sg = self.policy.create_security_group("web-sg", "Web servers", "vpc-123")
        assert sg["name"] == "web-sg"
        assert sg["ingress_rules"] == []

    def test_add_ingress_rule(self):
        self.policy.create_security_group("app-sg", "App tier", "vpc-123")
        rule = self.policy.add_ingress_rule("app-sg", "tcp", 443, 443, "10.0.0.0/16")
        assert rule["from_port"] == 443

    def test_baseline_violation_ssh_open_to_world(self):
        self.policy.create_security_group("bad-sg", "Bad SG", "vpc-123")
        self.policy.add_ingress_rule("bad-sg", "tcp", 22, 22, "0.0.0.0/0", "SSH open")
        violations = self.policy.validate_against_baseline()
        assert len(violations) == 1
        assert violations[0]["severity"] == "CRITICAL"
        assert "SSH" in violations[0]["message"]

    def test_no_violations_for_restricted_source(self):
        self.policy.create_security_group("good-sg", "Good SG", "vpc-123")
        self.policy.add_ingress_rule("good-sg", "tcp", 22, 22, "10.0.1.0/24", "SSH from bastion")
        violations = self.policy.validate_against_baseline()
        assert len(violations) == 0

    def test_overly_permissive_all_ports(self):
        self.policy.create_security_group("perm-sg", "Permissive", "vpc-123")
        self.policy.add_ingress_rule("perm-sg", "tcp", 0, 65535, "10.0.0.0/8")
        issues = self.policy.check_overly_permissive_rules()
        assert len(issues) == 1
        assert issues[0]["issue"] == "All ports open"

    def test_compliance_report_compliant(self):
        self.policy.create_security_group("clean-sg", "Clean", "vpc-123")
        self.policy.add_ingress_rule("clean-sg", "tcp", 443, 443, "10.0.0.0/16")
        report = self.policy.generate_compliance_report()
        assert report["compliant"] is True
        assert report["critical_violations"] == 0

    def test_compliance_report_non_compliant(self):
        self.policy.create_security_group("bad-sg", "Bad", "vpc-123")
        self.policy.add_ingress_rule("bad-sg", "tcp", 3306, 3306, "0.0.0.0/0")
        report = self.policy.generate_compliance_report()
        assert report["compliant"] is False
        assert report["critical_violations"] >= 1
