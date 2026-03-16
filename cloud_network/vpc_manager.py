"""VPC architecture design, CIDR planning, and subnet allocation."""

import ipaddress
from typing import Dict, List, Optional


class VPCManager:
    """Designs and validates VPC architectures for enterprise cloud environments."""

    SUBNET_TIERS = ("public", "private", "isolated")

    def __init__(self, region: str = "eu-west-2", az_count: int = 3):
        self.region = region
        self.az_count = az_count
        self.vpcs: List[Dict] = []

    # ------------------------------------------------------------------
    # CIDR helpers
    # ------------------------------------------------------------------

    @staticmethod
    def validate_cidr(cidr: str) -> bool:
        """Return True if *cidr* is a valid IPv4 network string."""
        try:
            ipaddress.IPv4Network(cidr, strict=False)
            return True
        except (ipaddress.AddressValueError, ValueError):
            return False

    @staticmethod
    def cidrs_overlap(cidr_a: str, cidr_b: str) -> bool:
        """Return True if two CIDR blocks overlap."""
        net_a = ipaddress.IPv4Network(cidr_a, strict=False)
        net_b = ipaddress.IPv4Network(cidr_b, strict=False)
        return net_a.overlaps(net_b)

    def validate_no_overlaps(self, new_cidr: str) -> bool:
        """Check *new_cidr* does not overlap any existing VPC."""
        for vpc in self.vpcs:
            if self.cidrs_overlap(new_cidr, vpc["cidr"]):
                return False
        return True

    # ------------------------------------------------------------------
    # VPC design
    # ------------------------------------------------------------------

    def design_vpc(
        self,
        name: str,
        cidr: str,
        environment: str = "production",
    ) -> Dict:
        """Create a VPC design with subnets distributed across AZs.

        Returns a dict describing the VPC, its subnets, route tables, and
        gateway associations.
        """
        if not self.validate_cidr(cidr):
            raise ValueError(f"Invalid CIDR: {cidr}")
        if not self.validate_no_overlaps(cidr):
            raise ValueError(f"CIDR {cidr} overlaps an existing VPC")

        network = ipaddress.IPv4Network(cidr, strict=False)
        subnets = self._allocate_subnets(network)

        vpc = {
            "name": name,
            "cidr": cidr,
            "region": self.region,
            "environment": environment,
            "subnets": subnets,
            "route_tables": self._build_route_tables(subnets),
            "internet_gateway": environment != "isolated",
            "nat_gateways": [
                f"{self.region}{chr(97 + i)}" for i in range(self.az_count)
            ],
        }
        self.vpcs.append(vpc)
        return vpc

    # ------------------------------------------------------------------
    # Subnet allocation
    # ------------------------------------------------------------------

    def _allocate_subnets(
        self, network: ipaddress.IPv4Network
    ) -> List[Dict]:
        """Split *network* into public / private / isolated subnets across AZs."""
        total_subnets = len(self.SUBNET_TIERS) * self.az_count
        # Find smallest prefix that yields enough subnets
        new_prefix = network.prefixlen
        while 2 ** (new_prefix - network.prefixlen) < total_subnets:
            new_prefix += 1

        sub_nets = list(network.subnets(new_prefix=new_prefix))
        result: List[Dict] = []
        idx = 0
        for tier in self.SUBNET_TIERS:
            for az_idx in range(self.az_count):
                az = f"{self.region}{chr(97 + az_idx)}"
                result.append(
                    {
                        "name": f"{tier}-{az}",
                        "cidr": str(sub_nets[idx]),
                        "tier": tier,
                        "availability_zone": az,
                    }
                )
                idx += 1
        return result

    def create_subnet_plan(self, cidr: str, tiers: Optional[List[str]] = None) -> List[Dict]:
        """Generate a subnet plan for an arbitrary CIDR and tier list."""
        tiers = tiers or list(self.SUBNET_TIERS)
        network = ipaddress.IPv4Network(cidr, strict=False)
        total = len(tiers) * self.az_count
        new_prefix = network.prefixlen
        while 2 ** (new_prefix - network.prefixlen) < total:
            new_prefix += 1

        sub_nets = list(network.subnets(new_prefix=new_prefix))
        plan: List[Dict] = []
        idx = 0
        for tier in tiers:
            for az_idx in range(self.az_count):
                az = f"{self.region}{chr(97 + az_idx)}"
                plan.append({"tier": tier, "az": az, "cidr": str(sub_nets[idx])})
                idx += 1
        return plan

    # ------------------------------------------------------------------
    # Route tables
    # ------------------------------------------------------------------

    def _build_route_tables(self, subnets: List[Dict]) -> List[Dict]:
        """Generate route table associations for each tier."""
        tables: List[Dict] = []
        seen_tiers: set = set()
        for subnet in subnets:
            tier = subnet["tier"]
            if tier in seen_tiers:
                continue
            seen_tiers.add(tier)
            routes = [{"destination": "10.0.0.0/8", "target": "local"}]
            if tier == "public":
                routes.append({"destination": "0.0.0.0/0", "target": "igw"})
            elif tier == "private":
                routes.append({"destination": "0.0.0.0/0", "target": "nat-gw"})
            tables.append({"tier": tier, "routes": routes})
        return tables

    # ------------------------------------------------------------------
    # Terraform-compatible output
    # ------------------------------------------------------------------

    def to_terraform_vars(self, vpc: Dict) -> Dict:
        """Return a dict suitable for a Terraform tfvars file."""
        return {
            "vpc_name": vpc["name"],
            "vpc_cidr": vpc["cidr"],
            "region": vpc["region"],
            "environment": vpc["environment"],
            "public_subnets": [
                s["cidr"] for s in vpc["subnets"] if s["tier"] == "public"
            ],
            "private_subnets": [
                s["cidr"] for s in vpc["subnets"] if s["tier"] == "private"
            ],
            "isolated_subnets": [
                s["cidr"] for s in vpc["subnets"] if s["tier"] == "isolated"
            ],
            "az_count": self.az_count,
        }
