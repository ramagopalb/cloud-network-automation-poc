"""Hybrid connectivity planning - VPN, Transit Gateway, Direct Connect."""

from typing import Dict, List, Optional


class ConnectivityManager:
    """Plans and validates hybrid connectivity between on-premises and cloud."""

    def __init__(self):
        self.vpn_connections: List[Dict] = []
        self.transit_gateways: List[Dict] = []
        self.direct_connects: List[Dict] = []

    # ------------------------------------------------------------------
    # VPN
    # ------------------------------------------------------------------

    def plan_vpn_connection(
        self,
        name: str,
        customer_gateway_ip: str,
        vpc_cidr: str,
        on_prem_cidr: str,
        vpn_type: str = "site-to-site",
        tunnel_count: int = 2,
        encryption: str = "AES-256",
    ) -> Dict:
        """Plan a VPN connection between on-prem and cloud VPC."""
        if vpn_type not in ("site-to-site", "client"):
            raise ValueError(f"Unsupported VPN type: {vpn_type}")

        conn = {
            "name": name,
            "type": vpn_type,
            "customer_gateway_ip": customer_gateway_ip,
            "vpc_cidr": vpc_cidr,
            "on_prem_cidr": on_prem_cidr,
            "tunnel_count": tunnel_count,
            "encryption": encryption,
            "status": "planned",
            "tunnels": [
                {
                    "id": f"tunnel-{i+1}",
                    "pre_shared_key": f"psk-{name}-{i+1}",
                    "inside_cidr": f"169.254.{10+i}.0/30",
                }
                for i in range(tunnel_count)
            ],
        }
        self.vpn_connections.append(conn)
        return conn

    # ------------------------------------------------------------------
    # Transit Gateway
    # ------------------------------------------------------------------

    def create_transit_gateway(
        self,
        name: str,
        asn: int = 64512,
        auto_accept: bool = True,
    ) -> Dict:
        """Create a Transit Gateway configuration."""
        tgw = {
            "name": name,
            "asn": asn,
            "auto_accept_shared_attachments": auto_accept,
            "attachments": [],
            "route_tables": [],
        }
        self.transit_gateways.append(tgw)
        return tgw

    def attach_vpc_to_transit_gateway(
        self, tgw_name: str, vpc_name: str, vpc_cidr: str, subnet_ids: Optional[List[str]] = None
    ) -> Dict:
        """Attach a VPC to an existing Transit Gateway."""
        tgw = self._find_tgw(tgw_name)
        attachment = {
            "type": "vpc",
            "vpc_name": vpc_name,
            "vpc_cidr": vpc_cidr,
            "subnet_ids": subnet_ids or [],
        }
        tgw["attachments"].append(attachment)
        return attachment

    def add_transit_gateway_route(
        self, tgw_name: str, destination_cidr: str, attachment_vpc: str
    ) -> Dict:
        """Add a route to the Transit Gateway route table."""
        tgw = self._find_tgw(tgw_name)
        route = {
            "destination": destination_cidr,
            "attachment": attachment_vpc,
        }
        tgw["route_tables"].append(route)
        return route

    def _find_tgw(self, name: str) -> Dict:
        for tgw in self.transit_gateways:
            if tgw["name"] == name:
                return tgw
        raise ValueError(f"Transit Gateway '{name}' not found")

    # ------------------------------------------------------------------
    # Direct Connect / ExpressRoute
    # ------------------------------------------------------------------

    def plan_direct_connect(
        self,
        name: str,
        location: str,
        bandwidth: str = "1Gbps",
        vlan: int = 100,
        bgp_asn: int = 65000,
    ) -> Dict:
        """Plan a Direct Connect / ExpressRoute connection."""
        dc = {
            "name": name,
            "location": location,
            "bandwidth": bandwidth,
            "vlan": vlan,
            "bgp_asn": bgp_asn,
            "virtual_interfaces": [],
            "status": "planned",
        }
        self.direct_connects.append(dc)
        return dc

    def add_virtual_interface(
        self, dc_name: str, vif_name: str, vif_type: str = "private", vlan: int = 200
    ) -> Dict:
        """Add a virtual interface to a Direct Connect connection."""
        dc = next((d for d in self.direct_connects if d["name"] == dc_name), None)
        if dc is None:
            raise ValueError(f"Direct Connect '{dc_name}' not found")
        vif = {"name": vif_name, "type": vif_type, "vlan": vlan}
        dc["virtual_interfaces"].append(vif)
        return vif

    # ------------------------------------------------------------------
    # Validation & topology
    # ------------------------------------------------------------------

    def validate_hybrid_connectivity(
        self, on_prem_cidrs: List[str], cloud_cidrs: List[str]
    ) -> Dict:
        """Validate that all on-prem CIDRs can reach all cloud CIDRs via planned connections."""
        reachable_on_prem = set()
        reachable_cloud = set()

        for vpn in self.vpn_connections:
            reachable_on_prem.add(vpn["on_prem_cidr"])
            reachable_cloud.add(vpn["vpc_cidr"])

        for tgw in self.transit_gateways:
            for att in tgw["attachments"]:
                reachable_cloud.add(att["vpc_cidr"])

        missing_on_prem = [c for c in on_prem_cidrs if c not in reachable_on_prem]
        missing_cloud = [c for c in cloud_cidrs if c not in reachable_cloud]

        return {
            "valid": len(missing_on_prem) == 0 and len(missing_cloud) == 0,
            "missing_on_prem_routes": missing_on_prem,
            "missing_cloud_routes": missing_cloud,
            "vpn_count": len(self.vpn_connections),
            "tgw_count": len(self.transit_gateways),
            "direct_connect_count": len(self.direct_connects),
        }

    def generate_topology_map(self) -> Dict:
        """Generate a connectivity topology map."""
        nodes: List[Dict] = []
        edges: List[Dict] = []

        for vpn in self.vpn_connections:
            nodes.append({"id": f"vpn-{vpn['name']}", "type": "vpn", "label": vpn["name"]})
            edges.append({
                "from": f"onprem-{vpn['customer_gateway_ip']}",
                "to": f"vpn-{vpn['name']}",
                "type": "vpn-tunnel",
            })

        for tgw in self.transit_gateways:
            nodes.append({"id": f"tgw-{tgw['name']}", "type": "transit_gateway", "label": tgw["name"]})
            for att in tgw["attachments"]:
                edges.append({
                    "from": f"tgw-{tgw['name']}",
                    "to": f"vpc-{att['vpc_name']}",
                    "type": "tgw-attachment",
                })

        for dc in self.direct_connects:
            nodes.append({"id": f"dc-{dc['name']}", "type": "direct_connect", "label": dc["name"]})

        return {"nodes": nodes, "edges": edges}
