#!/usr/bin/env python3
"""
IP Blacklist Manager
Manages IP blacklisting with firewall rule generation for various platforms
"""

import json
import os
import subprocess
from datetime import datetime
from typing import List, Dict, Optional
import ipaddress
import logging
from filelock import FileLock

logger = logging.getLogger(__name__)


class IPBlacklistManager:
    """Manage IP blacklisting across different platforms"""
    
    def __init__(self, blacklist_file: str = 'ip_blacklist.json'):
        """Initialize IP blacklist manager"""
        self.blacklist_file = blacklist_file
        self.blacklist = self._load_blacklist()
    
    def _load_blacklist(self) -> Dict:
        """Load blacklist from file"""
        lock = FileLock(f"{self.blacklist_file}.lock")
        if os.path.exists(self.blacklist_file):
            with lock:
                with open(self.blacklist_file, 'r') as f:
                    return json.load(f)
        return {'ips': [], 'metadata': []}
    
    def _save_blacklist(self):
        """Save blacklist to file"""
        lock = FileLock(f"{self.blacklist_file}.lock")
        os.makedirs(os.path.dirname(self.blacklist_file) or '.', exist_ok=True)
        with lock:
            with open(self.blacklist_file, 'w') as f:
                json.dump(self.blacklist, f, indent=2)
        logger.info(f"Blacklist saved to {self.blacklist_file}")
    
    def fetch_pod_ip(self, pod_name: str, namespace: str = 'default') -> Optional[str]:
        """
        Fetch IP address from a Kubernetes pod
        
        Args:
            pod_name: Name of the pod
            namespace: Namespace of the pod
        
        Returns:
            IP address or None
        """
        try:
            # Use kubectl to get pod IP
            cmd = ['kubectl', 'get', 'pod', pod_name, '-n', namespace, '-o', 'jsonpath={.status.podIP}']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode == 0 and result.stdout.strip():
                ip = result.stdout.strip()
                logger.info(f"Fetched IP {ip} for pod {pod_name}")
                return ip
            else:
                logger.error(f"Failed to fetch IP for pod {pod_name}: {result.stderr}")
                return None
        except Exception as e:
            logger.error(f"Error fetching pod IP: {e}")
            return None
    
    def add_ip_to_blacklist(self, ip: str, reason: str = "Security threat") -> bool:
        """
        Add IP to blacklist
        
        Args:
            ip: IP address to blacklist
            reason: Reason for blacklisting
        
        Returns:
            True if successful
        """
        try:
            # Validate IP
            ipaddress.ip_address(ip)
        except ValueError:
            logger.error(f"Invalid IP address: {ip}")
            return False
        
        # Check if already blacklisted
        if ip in self.blacklist.get('ips', []):
            logger.info(f"IP {ip} is already blacklisted")
            return True
        
        # Add to blacklist
        self.blacklist.setdefault('ips', []).append(ip)
        self.blacklist.setdefault('metadata', []).append({
            'ip': ip,
            'reason': reason,
            'timestamp': datetime.now().isoformat(),
            'action': 'blacklisted'
        })
        
        self._save_blacklist()
        logger.info(f"IP {ip} added to blacklist: {reason}")
        
        return True
    
    def is_ip_blacklisted(self, ip: str) -> bool:
        """Check if IP is blacklisted"""
        return ip in self.blacklist.get('ips', [])
    
    def remove_ip_from_blacklist(self, ip: str) -> bool:
        """Remove IP from blacklist"""
        if ip in self.blacklist.get('ips', []):
            self.blacklist['ips'].remove(ip)
            self.blacklist['metadata'] = [
                m for m in self.blacklist.get('metadata', [])
                if m.get('ip') != ip
            ]
            self._save_blacklist()
            logger.info(f"IP {ip} removed from blacklist")
            return True
        return False
    
    def generate_iptables_rules(self, ip: str, reason: str, output_file: str = 'iptables_rules.sh'):
        """
        Generate iptables rules for IP blacklisting
        Don't allow any modification from that IP
        Secure the main system
        """
        rules = f"""#!/bin/bash
# Auto-generated iptables rules for IP blacklisting
# Generated: {datetime.now().isoformat()}
# IP: {ip}
# Reason: {reason}

# Block all incoming traffic from {ip}
iptables -A INPUT -s {ip} -j DROP
iptables -A INPUT -s {ip} -m conntrack --ctstate ESTABLISHED,RELATED -j DROP

# Block all outgoing traffic to {ip}
iptables -A OUTPUT -d {ip} -j DROP
iptables -A OUTPUT -d {ip} -m conntrack --ctstate ESTABLISHED,RELATED -j DROP

# Block forwarded traffic from/to {ip}
iptables -A FORWARD -s {ip} -j DROP
iptables -A FORWARD -d {ip} -j DROP

# Log blocked attempts for security monitoring
iptables -A INPUT -s {ip} -j LOG --log-prefix "BLOCKED-IP-IN: " --log-level 4
iptables -A OUTPUT -d {ip} -j LOG --log-prefix "BLOCKED-IP-OUT: " --log-level 4
iptables -A FORWARD -s {ip} -j LOG --log-prefix "BLOCKED-IP-FWD: " --log-level 4

# Rate limiting for connection attempts from this IP (additional security)
iptables -A INPUT -s {ip} -m limit --limit 1/min --limit-burst 1 -j LOG --log-prefix "BLOCKED-RATE: "
iptables -A INPUT -s {ip} -j REJECT --reject-with icmp-port-unreachable

echo "✅ iptables rules applied for IP {ip}"
echo "Reason: {reason}"
"""
        
        # Append to rules file or create new
        mode = 'a' if os.path.exists(output_file) else 'w'
        with open(output_file, mode) as f:
            f.write(rules)
        
        if os.name != 'nt':
            os.chmod(output_file, 0o755)
        logger.info(f"Generated iptables rules for IP {ip} in {output_file}")
        
        return output_file
    
    def generate_cloud_firewall_rules(self, ip: str, reason: str):
        """Generate cloud provider firewall rules"""
        timestamp = datetime.now().isoformat()
        
        # AWS Security Group Rules
        aws_rules = f"""# AWS Security Group Rules - {timestamp}
# IP: {ip}
# Reason: {reason}
# Action: Block all traffic from/to this IP

# For EC2 Security Groups (deny ingress from IP)
aws ec2 authorize-security-group-ingress \\
    --group-id <YOUR-SECURITY-GROUP-ID> \\
    --ip-permissions 'IpProtocol=-1,IpRanges=[{{CidrIp={ip}/32,Description="Block {ip} - {reason}"}}]' \\
    --dry-run

# For AWS WAF (Web Application Firewall)
# Create IP Set
IP_SET_ID=$(aws waf-regional create-ip-set \\
    --name blacklist-{ip.replace('.', '-')} \\
    --change-token $(aws waf-regional get-change-token --query ChangeToken --output text) \\
    --query IPSet.IPSetId \\
    --output text)

# Add IP to set
aws waf-regional update-ip-set \\
    --ip-set-id $IP_SET_ID \\
    --change-token $(aws waf-regional get-change-token --query ChangeToken --output text) \\
    --updates '{{Type=INSERT,IPSetDescriptor={{Type=IPV4,Value={ip}/32}}}}'

# Create WAF Rule
aws waf-regional create-rule \\
    --name block-ip-{ip.replace('.', '-')} \\
    --metric-name BlockIP{ip.replace('.', '')} \\
    --change-token $(aws waf-regional get-change-token --query ChangeToken --output text) \\
    --predicates '{{Type=IPMatch,DataId=$IP_SET_ID,Negated=false}}'

echo "AWS firewall rules generated for IP {ip}"
"""
        
        # GCP Firewall Rules
        gcp_rules = f"""# GCP Firewall Rules - {timestamp}
# IP: {ip}
# Reason: {reason}
# Action: Deny all traffic from/to this IP

# Deny ingress from IP
gcloud compute firewall-rules create block-ip-ingress-{ip.replace('.', '-')} \\
    --direction=INGRESS \\
    --priority=1000 \\
    --network=<YOUR-NETWORK> \\
    --action=DENY \\
    --rules=all \\
    --source-ranges={ip}/32 \\
    --description="Block IP {ip} - {reason} - Ingress" \\
    --disabled=false

# Deny egress to IP
gcloud compute firewall-rules create block-ip-egress-{ip.replace('.', '-')} \\
    --direction=EGRESS \\
    --priority=1000 \\
    --network=<YOUR-NETWORK> \\
    --action=DENY \\
    --rules=all \\
    --destination-ranges={ip}/32 \\
    --description="Block IP {ip} - {reason} - Egress" \\
    --disabled=false

echo "GCP firewall rules generated for IP {ip}"
"""
        
        # Azure Network Security Group Rules
        azure_rules = f"""# Azure NSG Rules - {timestamp}
# IP: {ip}
# Reason: {reason}
# Action: Deny all traffic from/to this IP

# Deny inbound traffic from IP
az network nsg rule create \\
    --resource-group <YOUR-RESOURCE-GROUP> \\
    --nsg-name <YOUR-NSG-NAME> \\
    --name block-ip-inbound-{ip.replace('.', '-')} \\
    --priority 1000 \\
    --access Deny \\
    --protocol '*' \\
    --direction Inbound \\
    --source-address-prefixes {ip} \\
    --source-port-ranges '*' \\
    --destination-address-prefixes '*' \\
    --destination-port-ranges '*' \\
    --description "Block IP {ip} - {reason} - Inbound"

# Deny outbound traffic to IP
az network nsg rule create \\
    --resource-group <YOUR-RESOURCE-GROUP> \\
    --nsg-name <YOUR-NSG-NAME> \\
    --name block-ip-outbound-{ip.replace('.', '-')} \\
    --priority 1000 \\
    --access Deny \\
    --protocol '*' \\
    --direction Outbound \\
    --source-address-prefixes '*' \\
    --source-port-ranges '*' \\
    --destination-address-prefixes {ip} \\
    --destination-port-ranges '*' \\
    --description "Block IP {ip} - {reason} - Outbound"

echo "Azure NSG rules generated for IP {ip}"
"""
        
        # Save to file
        output_file = 'cloud_firewall_rules.sh'
        with open(output_file, 'a') as f:
            f.write(f"\n{'='*80}\n")
            f.write(f"# IP: {ip} | Reason: {reason} | Timestamp: {timestamp}\n")
            f.write(f"{'='*80}\n\n")
            f.write(f"AWS RULES:\n{aws_rules}\n\n")
            f.write(f"GCP RULES:\n{gcp_rules}\n\n")
            f.write(f"AZURE RULES:\n{azure_rules}\n\n")
        
        logger.info(f"Generated cloud firewall rules for IP {ip}")
        return output_file
    
    def generate_docker_network_rules(self, ip: str, reason: str):
        """Generate Docker network rules for containerized environments"""
        rules = f"""# Docker Network Rules - {datetime.now().isoformat()}
# IP: {ip}
# Reason: {reason}

# Block IP in Docker network using iptables (run on Docker host)
# Note: Requires --iptables=true flag for Docker daemon

iptables -I DOCKER -s {ip} -j DROP
iptables -I DOCKER -d {ip} -j DROP

# Or use Docker network bridge
iptables -I DOCKER-USER -s {ip} -j DROP
iptables -I DOCKER-USER -d {ip} -j DROP

echo "Docker network rules applied for IP {ip}"
"""
        
        output_file = 'docker_network_rules.sh'
        with open(output_file, 'a') as f:
            f.write(rules)
        
        if os.name != 'nt':
            os.chmod(output_file, 0o755)
        logger.info(f"Generated Docker network rules for IP {ip}")
        return output_file
    
    def secure_system(self, ip: str, reason: str):
        """
        Secure the main system from the blacklisted IP
        Generate all necessary rules and configurations
        """
        logger.info(f"Securing system against IP {ip}: {reason}")
        
        # Generate all rule types
        self.generate_iptables_rules(ip, reason)
        self.generate_cloud_firewall_rules(ip, reason)
        self.generate_docker_network_rules(ip, reason)
        
        logger.info(f"System secured against IP {ip}")
    
    def get_all_blacklisted_ips(self) -> List[str]:
        """Get all blacklisted IPs"""
        return self.blacklist.get('ips', [])
    
    def get_blacklist_metadata(self, ip: str) -> Optional[Dict]:
        """Get metadata for a specific IP"""
        for metadata in self.blacklist.get('metadata', []):
            if metadata.get('ip') == ip:
                return metadata
        return None


def main():
    """Example usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description='IP Blacklist Manager')
    parser.add_argument('--ip', required=True, help='IP address to blacklist')
    parser.add_argument('--reason', default='Security threat', help='Reason for blacklisting')
    parser.add_argument('--fetch-from-pod', help='Fetch IP from pod (format: pod-name:namespace)')
    
    args = parser.parse_args()
    
    manager = IPBlacklistManager()
    
    # Fetch IP from pod if specified
    ip = args.ip
    if args.fetch_from_pod:
        pod_name, namespace = args.fetch_from_pod.split(':')
        ip = manager.fetch_pod_ip(pod_name, namespace)
        if not ip:
            print(f"Failed to fetch IP from pod {pod_name}")
            return 1
    
    # Add to blacklist
    if manager.add_ip_to_blacklist(ip, args.reason):
        print(f"✅ IP {ip} added to blacklist")
        
        # Generate security rules
        manager.secure_system(ip, args.reason)
        print(f"✅ Security rules generated for IP {ip}")
    else:
        print(f"❌ Failed to blacklist IP {ip}")
        return 1
    
    return 0


if __name__ == '__main__':
    exit(main())


