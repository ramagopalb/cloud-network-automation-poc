"""Network security policy management - security groups, NACLs, compliance."""

import ipaddress
from typing import Dict, List, Optional


class NetworkSecurityPolicy:
    """Manages security groups, NACLs, and compliance validation."""

    # Enterprise baseline: ports that must NEVER be open to 0.0.0.0/0
    RESTRICTED_PORTS = {
        22: "SSH",
        3389: "RDP",
        3306: "MySQL",
        5432: "PostgreSQL",
        1433: "MSSQL",
        27017: "MongoDB",
    }

    def __init__(self, environment: str = "production"):
        self.environment = environment
        self.security_groups: List[Dict] = []
        self.nacls: List[Dict] = []

    # ------------------------------------------------------------------
    # Security Groups
    # ------------------------------------------------------------------

    def create_security_group(
        self, name: str, description: str, vpc_id: str
    ) -> Dict:
        """Create a security group definition."""
        sg = {
            "name": name,
            "description": description,
            "vpc_id": vpc_id,
            "ingress_rules": [],
            "egress_rules": [],
        }
        self.security_groups.append(sg)
        return sg

    def add_ingress_rule(
        self,
        sg_name: str,
        protocol: str,
        from_port: int,
        to_port: int,
        source: str,
        description: str = "",
    ) -> Dict:
        """Add an ingress rule to a security group."""
        sg = self._find_sg(sg_name)
        rule = {
            "direction": "ingress",
            "protocol": protocol,
            "from_port": from_port,
            "to_port": to_port,
            "source": source,
            "description": description,
        }
        sg["ingress_rules"].append(rule)
        return rule

    def add_egress_rule(
        self,
        sg_name: str,
        protocol: str,
        from_port: int,
        to_port: int,
        destination: str,
        description: str = "",
    ) -> Dict:
        """Add an egress rule to a security group."""
        sg = self._find_sg(sg_name)
        rule = {
            "direction": "egress",
            "protocol": protocol,
            "from_port": from_port,
            "to_port": to_port,
            "destination": destination,
            "description": description,
        }
        sg["egress_rules"].append(rule)
        return rule

    def _find_sg(self, name: str) -> Dict:
        for sg in self.security_groups:
            if sg["name"] == name:
                return sg
        raise ValueError(f"Security group '{name}' not found")

    # ------------------------------------------------------------------
    # NACLs
    # ------------------------------------------------------------------

    def create_nacl(self, name: str, vpc_id: str) -> Dict:
        """Create a Network ACL definition."""
        nacl = {
            "name": name,
            "vpc_id": vpc_id,
            "inbound_rules": [],
            "outbound_rules": [],
        }
        self.nacls.append(nacl)
        return nacl

    def add_nacl_rule(
        self,
        nacl_name: str,
        direction: str,
        rule_number: int,
        protocol: str,
        port_range: str,
        cidr: str,
        action: str = "allow",
    ) -> Dict:
        """Add a rule to a NACL (inbound or outbound)."""
        nacl = next((n for n in self.nacls if n["name"] == nacl_name), None)
        if nacl is None:
            raise ValueError(f"NACL '{nacl_name}' not found")

        rule = {
            "rule_number": rule_number,
            "protocol": protocol,
            "port_range": port_range,
            "cidr": cidr,
            "action": action,
        }
        key = "inbound_rules" if direction == "inbound" else "outbound_rules"
        nacl[key].append(rule)
        return rule

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def validate_against_baseline(self) -> List[Dict]:
        """Check all security groups against enterprise baseline rules.

        Returns a list of violations.
        """
        violations: List[Dict] = []
        for sg in self.security_groups:
            for rule in sg["ingress_rules"]:
                violation = self._check_rule(sg["name"], rule)
                if violation:
                    violations.append(violation)
        return violations

    def _check_rule(self, sg_name: str, rule: Dict) -> Optional[Dict]:
        """Check a single rule for violations."""
        source = rule.get("source", "")
        from_port = rule["from_port"]
        to_port = rule["to_port"]

        # Check for restricted ports open to the world
        if source in ("0.0.0.0/0", "::/0"):
            for port, svc in self.RESTRICTED_PORTS.items():
                if from_port <= port <= to_port:
                    return {
                        "security_group": sg_name,
                        "severity": "CRITICAL",
                        "rule": rule,
                        "message": f"{svc} (port {port}) is open to the internet",
                    }

        # Check for overly broad CIDR in production
        if self.environment == "production" and source not in ("", "sg-self"):
            try:
                net = ipaddress.IPv4Network(source, strict=False)
                if net.prefixlen < 16 and source != "10.0.0.0/8":
                    return {
                        "security_group": sg_name,
                        "severity": "WARNING",
                        "rule": rule,
                        "message": f"Overly broad source CIDR: {source} (/{net.prefixlen})",
                    }
            except (ipaddress.AddressValueError, ValueError):
                pass

        return None

    def check_overly_permissive_rules(self) -> List[Dict]:
        """Identify rules that grant overly broad access."""
        issues: List[Dict] = []
        for sg in self.security_groups:
            for rule in sg["ingress_rules"]:
                if rule["from_port"] == 0 and rule["to_port"] == 65535:
                    issues.append({
                        "security_group": sg["name"],
                        "issue": "All ports open",
                        "rule": rule,
                    })
                if rule.get("source") == "0.0.0.0/0" and rule["protocol"] == "-1":
                    issues.append({
                        "security_group": sg["name"],
                        "issue": "All traffic from anywhere",
                        "rule": rule,
                    })
        return issues

    # ------------------------------------------------------------------
    # Compliance report
    # ------------------------------------------------------------------

    def generate_compliance_report(self) -> Dict:
        """Generate a compliance report for all security groups and NACLs."""
        violations = self.validate_against_baseline()
        permissive = self.check_overly_permissive_rules()

        critical = [v for v in violations if v["severity"] == "CRITICAL"]
        warnings = [v for v in violations if v["severity"] == "WARNING"]

        total_sg_rules = sum(
            len(sg["ingress_rules"]) + len(sg["egress_rules"])
            for sg in self.security_groups
        )

        return {
            "environment": self.environment,
            "total_security_groups": len(self.security_groups),
            "total_nacls": len(self.nacls),
            "total_rules": total_sg_rules,
            "critical_violations": len(critical),
            "warnings": len(warnings),
            "overly_permissive_rules": len(permissive),
            "compliant": len(critical) == 0,
            "details": {
                "violations": violations,
                "permissive_rules": permissive,
            },
        }
