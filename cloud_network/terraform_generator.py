"""Terraform HCL generation for network resources."""

from typing import Dict, List, Optional

import yaml

try:
    from jinja2 import Template
except ImportError:
    Template = None  # type: ignore


class TerraformNetworkGenerator:
    """Generates Terraform configurations for cloud network resources."""

    def __init__(self, provider: str = "aws", region: str = "eu-west-2"):
        self.provider = provider
        self.region = region
        self.resources: List[Dict] = []

    # ------------------------------------------------------------------
    # VPC resources
    # ------------------------------------------------------------------

    def generate_vpc(self, name: str, cidr: str, tags: Optional[Dict] = None) -> str:
        """Generate Terraform HCL for a VPC resource."""
        tags = tags or {}
        tags.setdefault("Name", name)
        tags.setdefault("ManagedBy", "terraform")
        tag_lines = "\n".join(f'    {k} = "{v}"' for k, v in tags.items())

        hcl = f'''resource "aws_vpc" "{self._safe(name)}" {{
  cidr_block           = "{cidr}"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {{
{tag_lines}
  }}
}}'''
        self._track("aws_vpc", name, hcl)
        return hcl

    def generate_subnet(
        self, name: str, vpc_ref: str, cidr: str, az: str, public: bool = False
    ) -> str:
        """Generate Terraform HCL for a subnet resource."""
        hcl = f'''resource "aws_subnet" "{self._safe(name)}" {{
  vpc_id                  = aws_vpc.{self._safe(vpc_ref)}.id
  cidr_block              = "{cidr}"
  availability_zone       = "{az}"
  map_public_ip_on_launch = {str(public).lower()}

  tags = {{
    Name = "{name}"
  }}
}}'''
        self._track("aws_subnet", name, hcl)
        return hcl

    # ------------------------------------------------------------------
    # Security groups
    # ------------------------------------------------------------------

    def generate_security_group(
        self,
        name: str,
        vpc_ref: str,
        description: str,
        ingress_rules: Optional[List[Dict]] = None,
        egress_rules: Optional[List[Dict]] = None,
    ) -> str:
        """Generate Terraform HCL for a security group with rules."""
        ingress_rules = ingress_rules or []
        egress_rules = egress_rules or []

        ingress_blocks = ""
        for rule in ingress_rules:
            ingress_blocks += f'''
  ingress {{
    from_port   = {rule["from_port"]}
    to_port     = {rule["to_port"]}
    protocol    = "{rule.get("protocol", "tcp")}"
    cidr_blocks = ["{rule.get("source", "0.0.0.0/0")}"]
    description = "{rule.get("description", "")}"
  }}
'''

        egress_blocks = ""
        for rule in egress_rules:
            egress_blocks += f'''
  egress {{
    from_port   = {rule["from_port"]}
    to_port     = {rule["to_port"]}
    protocol    = "{rule.get("protocol", "tcp")}"
    cidr_blocks = ["{rule.get("destination", "0.0.0.0/0")}"]
    description = "{rule.get("description", "")}"
  }}
'''

        hcl = f'''resource "aws_security_group" "{self._safe(name)}" {{
  name        = "{name}"
  description = "{description}"
  vpc_id      = aws_vpc.{self._safe(vpc_ref)}.id
{ingress_blocks}{egress_blocks}
  tags = {{
    Name = "{name}"
  }}
}}'''
        self._track("aws_security_group", name, hcl)
        return hcl

    # ------------------------------------------------------------------
    # Transit Gateway
    # ------------------------------------------------------------------

    def generate_transit_gateway(
        self, name: str, asn: int = 64512, auto_accept: bool = True
    ) -> str:
        """Generate Terraform HCL for a Transit Gateway."""
        hcl = f'''resource "aws_ec2_transit_gateway" "{self._safe(name)}" {{
  amazon_side_asn                 = {asn}
  auto_accept_shared_attachments  = "{("enable" if auto_accept else "disable")}"
  default_route_table_association = "enable"
  default_route_table_propagation = "enable"

  tags = {{
    Name = "{name}"
  }}
}}'''
        self._track("aws_ec2_transit_gateway", name, hcl)
        return hcl

    def generate_tgw_vpc_attachment(
        self, name: str, tgw_ref: str, vpc_ref: str, subnet_refs: Optional[List[str]] = None
    ) -> str:
        """Generate Terraform HCL for a TGW VPC attachment."""
        subnet_refs = subnet_refs or []
        subnet_ids = ", ".join(
            f"aws_subnet.{self._safe(s)}.id" for s in subnet_refs
        ) if subnet_refs else "[]"

        hcl = f'''resource "aws_ec2_transit_gateway_vpc_attachment" "{self._safe(name)}" {{
  transit_gateway_id = aws_ec2_transit_gateway.{self._safe(tgw_ref)}.id
  vpc_id             = aws_vpc.{self._safe(vpc_ref)}.id
  subnet_ids         = [{subnet_ids}]

  tags = {{
    Name = "{name}"
  }}
}}'''
        self._track("aws_ec2_transit_gateway_vpc_attachment", name, hcl)
        return hcl

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def validate_configuration(self) -> Dict:
        """Validate generated Terraform against best practices."""
        issues: List[Dict] = []

        for res in self.resources:
            hcl = res["hcl"]
            # Check: VPCs should have DNS enabled
            if res["type"] == "aws_vpc" and "enable_dns_support" not in hcl:
                issues.append({
                    "resource": res["name"],
                    "issue": "DNS support not enabled",
                    "severity": "WARNING",
                })
            # Check: subnets should not map public IPs by default
            if res["type"] == "aws_subnet" and "map_public_ip_on_launch = true" in hcl:
                issues.append({
                    "resource": res["name"],
                    "issue": "Public IP auto-assign enabled",
                    "severity": "INFO",
                })
            # Check: tags present
            if "tags" not in hcl:
                issues.append({
                    "resource": res["name"],
                    "issue": "No tags defined",
                    "severity": "WARNING",
                })

        return {
            "total_resources": len(self.resources),
            "issues": issues,
            "valid": all(i["severity"] != "ERROR" for i in issues),
        }

    # ------------------------------------------------------------------
    # Multi-account / multi-region
    # ------------------------------------------------------------------

    def generate_provider_block(
        self, region: str, profile: Optional[str] = None, alias: Optional[str] = None
    ) -> str:
        """Generate a Terraform provider block."""
        alias_line = f'\n  alias  = "{alias}"' if alias else ""
        profile_line = f'\n  profile = "{profile}"' if profile else ""
        return f'''provider "aws" {{
  region = "{region}"{alias_line}{profile_line}
}}'''

    def generate_multi_region_config(self, regions: List[str]) -> str:
        """Generate provider blocks for multiple regions."""
        blocks = []
        for i, region in enumerate(regions):
            alias = region.replace("-", "_") if i > 0 else None
            blocks.append(self.generate_provider_block(region, alias=alias))
        return "\n\n".join(blocks)

    # ------------------------------------------------------------------
    # Full config export
    # ------------------------------------------------------------------

    def export_all(self) -> str:
        """Export all generated resources as a single HCL string."""
        return "\n\n".join(r["hcl"] for r in self.resources)

    def export_as_yaml(self) -> str:
        """Export resource metadata as YAML."""
        meta = [
            {"type": r["type"], "name": r["name"]}
            for r in self.resources
        ]
        return yaml.dump(meta, default_flow_style=False)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _safe(name: str) -> str:
        """Convert a name to a Terraform-safe identifier."""
        return name.replace("-", "_").replace(" ", "_").lower()

    def _track(self, res_type: str, name: str, hcl: str) -> None:
        self.resources.append({"type": res_type, "name": name, "hcl": hcl})
