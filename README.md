# Cloud Network Automation Platform POC

A demonstration of enterprise cloud network automation for hybrid cloud environments, showcasing VPC design, hybrid connectivity planning, network security policy enforcement, traffic monitoring, and Infrastructure-as-Code generation for regulated industries.

## Overview

This proof-of-concept implements a Python-based cloud network automation platform that addresses key challenges in managing cloud networking at scale across hybrid environments. It demonstrates competency in:

- **VPC Architecture Design** - Automated CIDR planning, subnet allocation, and multi-AZ distribution
- **Hybrid Connectivity** - Site-to-site VPN, Transit Gateway, and Direct Connect planning
- **Network Security** - Policy enforcement, compliance validation, and audit reporting
- **Traffic Monitoring** - Flow log analysis, anomaly detection, and health dashboards
- **Infrastructure as Code** - Terraform HCL generation for reproducible network deployments

## Features

- Automated VPC design with CIDR validation and overlap detection
- Multi-tier subnet planning (public, private, isolated) across availability zones
- VPN and Transit Gateway connectivity planning with topology mapping
- Security group and NACL management with enterprise baseline enforcement
- VPC Flow Log analysis with anomaly detection and alerting
- Terraform configuration generation with best-practice validation
- Multi-account and multi-region support
- Compliance reporting for regulated environments (pharma, finance, healthcare)

## Project Structure

```
POC_Project/
├── README.md
├── requirements.txt
├── .gitignore
├── cloud_network/
│   ├── __init__.py
│   ├── vpc_manager.py            # VPC architecture design & CIDR planning
│   ├── connectivity_manager.py   # Hybrid connectivity & Transit Gateway
│   ├── security_policy.py        # Security groups, NACLs, compliance
│   ├── network_monitor.py        # Flow log analysis & anomaly detection
│   └── terraform_generator.py    # Terraform HCL generation
└── tests/
    ├── __init__.py
    ├── test_vpc_manager.py
    ├── test_connectivity_manager.py
    ├── test_security_policy.py
    ├── test_network_monitor.py
    └── test_terraform_generator.py
```

## Quick Start

```bash
# Clone the repository
git clone https://github.com/ramagopalb/cloud-network-automation-poc.git
cd cloud-network-automation-poc

# Install dependencies
pip install -r requirements.txt

# Run tests
pytest -q
```

## Testing

```bash
# Run all tests
pytest -q

# Run tests with verbose output
pytest -v

# Run a specific test module
pytest tests/test_vpc_manager.py -v
```

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                  Cloud Network Platform                  │
├──────────┬──────────┬──────────┬──────────┬─────────────┤
│   VPC    │ Connect  │ Security │ Monitor  │  Terraform  │
│ Manager  │ Manager  │  Policy  │          │  Generator  │
├──────────┴──────────┴──────────┴──────────┴─────────────┤
│              Core Network Utilities                      │
│         (CIDR math, validation, topology)                │
└─────────────────────────────────────────────────────────┘
```

- **VPC Manager** designs network architectures with proper CIDR allocation
- **Connectivity Manager** plans hybrid links (VPN, Transit GW, Direct Connect)
- **Security Policy** enforces enterprise baselines and generates compliance reports
- **Network Monitor** analyses flow logs and detects anomalous traffic
- **Terraform Generator** produces validated IaC for all network resources

## Key Technologies

- **Python 3.8+** - Core automation language
- **Terraform** - Infrastructure as Code target
- **Jinja2** - Template engine for HCL generation
- **PyYAML** - Configuration management
- **ipaddress** - CIDR and subnet calculations
- **pytest** - Testing framework
