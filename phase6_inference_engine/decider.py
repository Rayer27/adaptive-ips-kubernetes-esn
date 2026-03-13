#!/usr/bin/env python3
"""
Kubernetes Pod Quarantine and IP Blacklisting System
This script implements automated pod quarantine and IP blacklisting based on anomaly detection
"""

import json
import yaml
import os
import sys
import logging
import subprocess
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, asdict

import ipaddress

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('pod_quarantine.log', encoding='utf-8'),
        logging.StreamHandler(open(sys.stdout.fileno(), mode='w', encoding='utf-8', closefd=False)
                              if sys.platform == 'win32' else sys.stderr)
    ]
)
logger = logging.getLogger(__name__)

try:
    from kubernetes import client, config
    from kubernetes.client.rest import ApiException
    KUBERNETES_AVAILABLE = True
except ImportError:
    KUBERNETES_AVAILABLE = False
    logger.warning("Kubernetes library not installed. Install with: pip install kubernetes")
    # Create dummy classes for type hints
    class ApiException(Exception):
        pass


@dataclass
class PodInfo:
    """Pod information structure"""
    name: str
    namespace: str
    ip: str
    status: str  # "normal", "suspicious", "compromised", "blocked"
    labels: Dict[str, str]
    timestamp: str


@dataclass
class QuarantinePolicy:
    """Quarantine policy structure"""
    pod_name: str
    namespace: str
    ip: str
    status: str
    actions: List[str]
    block_status: str
    timestamp: str
    policy_name: str


class KubernetesQuarantineManager:
    """Main class for managing pod quarantine and IP blacklisting"""
    
    def __init__(self, kubeconfig_path: Optional[str] = None):
        """Initialize Kubernetes client"""
        if not KUBERNETES_AVAILABLE:
            raise ImportError(
                "Kubernetes library is not installed. "
                "Install it with: pip install kubernetes"
            )
        
        try:
            if kubeconfig_path and os.path.exists(kubeconfig_path):
                config.load_kube_config(config_file=kubeconfig_path)
            else:
                # Try in-cluster config first, then fallback to default kubeconfig
                try:
                    config.load_incluster_config()
                    logger.info("Using in-cluster Kubernetes configuration")
                except Exception:
                    config.load_kube_config()
                    logger.info("Using default kubeconfig")
            
            self.v1 = client.CoreV1Api()
            self.networking_v1 = client.NetworkingV1Api()
            self.apps_v1 = client.AppsV1Api()
            logger.info("Kubernetes client initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize Kubernetes client: {e}")
            raise
    
    def check_pod_should_be_blocked(self, pod_name: str, namespace: str, 
                                   anomaly_score: float = None,
                                   model_prediction: int = None) -> Tuple[bool, str]:
        """
        Step 1: Check whether to block the pod or not
        
        Args:
            pod_name: Name of the pod
            namespace: Namespace of the pod
            anomaly_score: Anomaly score from detection model (0-1)
            model_prediction: Model prediction (0=normal, 1=anomaly)
        
        Returns:
            Tuple of (should_block: bool, reason: str)
        """
        try:
            pod = self.v1.read_namespaced_pod(name=pod_name, namespace=namespace)
            
            # Check if pod already has compromised label
            labels = pod.metadata.labels or {}
            if labels.get('security-status') == 'compromised':
                return True, "Pod already marked as compromised"
            
            # Logic: Block if anomaly score > threshold OR model prediction indicates anomaly
            BLOCK_THRESHOLD = 0.7  # Threshold for blocking
            
            should_block = False
            reason = ""
            
            if model_prediction is not None:
                if model_prediction == 1:  # Anomaly detected
                    should_block = True
                    reason = "Model detected anomaly"
            
            if anomaly_score is not None:
                if anomaly_score >= BLOCK_THRESHOLD:
                    should_block = True
                    reason = f"Anomaly score {anomaly_score:.2f} exceeds threshold {BLOCK_THRESHOLD}"
            
            # Additional checks: suspicious behavior patterns
            pod_status = pod.status.phase
            if pod_status not in ['Running', 'Pending']:
                logger.warning(f"Pod {pod_name} has unusual status: {pod_status}")
            
            # Check pod age and restart count (frequent restarts might indicate compromise)
            if pod.status.container_statuses:
                for container_status in pod.status.container_statuses:
                    if container_status.restart_count > 5:
                        should_block = True
                        reason = f"Excessive restarts ({container_status.restart_count})"
                        break
            
            logger.info(f"Pod {pod_name} block decision: {should_block} - {reason}")
            return should_block, reason
            
        except ApiException as e:
            logger.error(f"Kubernetes API error while checking pod {pod_name}: {e}")
            return False, f"API error: {e.reason}"
        except Exception as e:
            logger.error(f"Error checking pod {pod_name}: {e}")
            return False, str(e)
    
    def check_ip_blacklisted(self, ip: str) -> bool:
        """
        Step 2: Check if IP is already blacklisted
        
        Args:
            ip: IP address to check
        
        Returns:
            True if IP is blacklisted, False otherwise
        """
        try:
            # Validate IP address
            ipaddress.ip_address(ip)
        except ValueError:
            logger.error(f"Invalid IP address: {ip}")
            return False
        
        # Check local blacklist file
        blacklist_file = 'ip_blacklist.json'
        if os.path.exists(blacklist_file):
            with open(blacklist_file, 'r') as f:
                blacklist = json.load(f)
                if ip in blacklist.get('ips', []):
                    logger.info(f"IP {ip} is already in blacklist")
                    return True
        
        # Check Kubernetes NetworkPolicy for IP blocks
        try:
            policies = self.networking_v1.list_network_policy_for_all_namespaces()
            for policy in policies.items:
                if hasattr(policy.spec, 'ingress'):
                    for ingress_rule in policy.spec.ingress or []:
                        if hasattr(ingress_rule, 'from'):
                            for source in ingress_rule.from_ or []:
                                if hasattr(source, 'ip_block'):
                                    if hasattr(source.ip_block, 'cidr'):
                                        network = ipaddress.ip_network(source.ip_block.cidr, strict=False)
                                        if ipaddress.ip_address(ip) in network:
                                            logger.info(f"IP {ip} is blocked by NetworkPolicy {policy.metadata.name}")
                                            return True
        except Exception as e:
            logger.warning(f"Error checking NetworkPolicy blacklist: {e}")
        
        logger.info(f"IP {ip} is not blacklisted")
        return False
    
    def blacklist_ip(self, ip: str, reason: str = "Pod quarantine") -> bool:
        """
        Step 3: Blacklist an IP address
        
        Args:
            ip: IP address to blacklist
            reason: Reason for blacklisting
        
        Returns:
            True if successful, False otherwise
        """
        try:
            # Validate IP
            ip_obj = ipaddress.ip_address(ip)
        except ValueError:
            logger.error(f"Invalid IP address: {ip}")
            return False
        
        # Update local blacklist
        blacklist_file = 'ip_blacklist.json'
        blacklist = {'ips': [], 'metadata': []}
        
        if os.path.exists(blacklist_file):
            with open(blacklist_file, 'r') as f:
                blacklist = json.load(f)
        
        if ip not in blacklist.get('ips', []):
            blacklist.setdefault('ips', []).append(ip)
            blacklist.setdefault('metadata', []).append({
                'ip': ip,
                'reason': reason,
                'timestamp': datetime.now().isoformat(),
                'action': 'blacklisted'
            })
            
            with open(blacklist_file, 'w') as f:
                json.dump(blacklist, f, indent=2)
            
            logger.info(f"IP {ip} added to blacklist: {reason}")
        
        # Generate firewall/iptables rules (for Linux systems)
        self._generate_firewall_rules(ip, reason)
        
        # Generate cloud firewall rules (AWS, GCP, Azure examples)
        self._generate_cloud_firewall_rules(ip, reason)
        
        return True
    
    def _generate_firewall_rules(self, ip: str, reason: str):
        """Generate iptables rules for IP blacklisting"""
        rules_file = 'iptables_rules.sh'
        
        rules = f"""#!/bin/bash
# Auto-generated IP blacklist rules - {datetime.now().isoformat()}
# IP: {ip}
# Reason: {reason}

# Block incoming traffic from {ip}
iptables -A INPUT -s {ip} -j DROP
iptables -A FORWARD -s {ip} -j DROP

# Block outgoing traffic to {ip}
iptables -A OUTPUT -d {ip} -j DROP

# Log blocked attempts
iptables -A INPUT -s {ip} -j LOG --log-prefix "BLOCKED-IP: " --log-level 4
iptables -A OUTPUT -d {ip} -j LOG --log-prefix "BLOCKED-IP: " --log-level 4

echo "Rules added for IP {ip}"
"""
        
        with open(rules_file, 'a') as f:
            f.write(rules)
        
        if os.name != 'nt':
            os.chmod(rules_file, 0o755)
        logger.info(f"Generated iptables rules for IP {ip} in {rules_file}")
    
    def _generate_cloud_firewall_rules(self, ip: str, reason: str):
        """Generate cloud provider firewall rules"""
        
        # AWS Security Group Rules
        aws_rules = f"""# AWS Security Group Rules - {datetime.now().isoformat()}
# IP: {ip}
# Reason: {reason}

aws ec2 authorize-security-group-ingress \\
    --group-id <YOUR-SECURITY-GROUP-ID> \\
    --protocol -1 \\
    --source-group <YOUR-SECURITY-GROUP-ID> \\
    --description "Block IP {ip} - {reason}"

# Or use AWS WAF Rule
aws waf-regional create-ip-set \\
    --name blacklist-{ip.replace('.', '-')} \\
    --ip-descriptors "{{Type=IPV4,Value={ip}/32}}"

aws waf-regional create-rule \\
    --name block-ip-{ip.replace('.', '-')} \\
    --metric-name BlockIP{ip.replace('.', '')} \\
    --predicates Type=IPMatch,DataId=<IP-SET-ID>,Negated=false
"""
        
        # GCP Firewall Rules
        gcp_rules = f"""# GCP Firewall Rules - {datetime.now().isoformat()}
# IP: {ip}
# Reason: {reason}

gcloud compute firewall-rules create block-ip-{ip.replace('.', '-')} \\
    --direction=INGRESS \\
    --priority=1000 \\
    --network=<YOUR-NETWORK> \\
    --action=DENY \\
    --rules=all \\
    --source-ranges={ip}/32 \\
    --description="Block IP {ip} - {reason}"
"""
        
        # Azure Network Security Group Rules
        azure_rules = f"""# Azure NSG Rules - {datetime.now().isoformat()}
# IP: {ip}
# Reason: {reason}

az network nsg rule create \\
    --resource-group <YOUR-RESOURCE-GROUP> \\
    --nsg-name <YOUR-NSG-NAME> \\
    --name block-ip-{ip.replace('.', '-')} \\
    --priority 1000 \\
    --access Deny \\
    --protocol '*' \\
    --direction Inbound \\
    --source-address-prefixes {ip} \\
    --description "Block IP {ip} - {reason}"
"""
        
        with open('cloud_firewall_rules.txt', 'a') as f:
            f.write(f"\n{'='*80}\n")
            f.write(f"AWS RULES:\n{aws_rules}\n")
            f.write(f"\nGCP RULES:\n{gcp_rules}\n")
            f.write(f"\nAZURE RULES:\n{azure_rules}\n")
        
        logger.info(f"Generated cloud firewall rules for IP {ip}")
    
    def get_pod_ip(self, pod_name: str, namespace: str) -> Optional[str]:
        """Fetch the IP address of a pod"""
        try:
            pod = self.v1.read_namespaced_pod(name=pod_name, namespace=namespace)
            return pod.status.pod_ip
        except ApiException as e:
            logger.error(f"Error fetching pod IP for {pod_name}: {e}")
            return None
    
    def create_quarantine_network_policy(self, pod_name: str, namespace: str, 
                                        ip: str, status: str = "blocked") -> Dict:
        """
        Step 4: Create or update NetworkPolicy for pod quarantine
        
        Args:
            pod_name: Name of the pod to quarantine
            namespace: Namespace of the pod
            ip: IP address of the pod
            status: Status of the pod (blocked, compromised, etc.)
        
        Returns:
            Dictionary with policy information
        """
        policy_name = f"ips-quarantine-block-{pod_name}"
        
        # Create comprehensive NetworkPolicy with all required fields
        network_policy = {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': policy_name,
                'namespace': namespace,
                'labels': {
                    'managed-by': 'quarantine-system',
                    'pod-name': pod_name,
                    'status': status,
                },
                'annotations': {
                    'quarantine-reason': 'Anomaly detected',
                    'quarantine-ip': ip,
                    'actions-taken': 'network-isolation,ip-blacklist',
                    'block-timestamp': datetime.now().isoformat()
                }
            },
            'spec': {
                'podSelector': {
                    'matchLabels': {
                        'security-status': 'compromised'
                    }
                },
                'policyTypes': ['Ingress', 'Egress'],
                # Empty ingress/egress = Deny All
                'ingress': [],
                'egress': []
            }
        }
        
        # Save policy to YAML file
        policy_file = f'network_policies/{policy_name}.yaml'
        os.makedirs('network_policies', exist_ok=True)
        
        with open(policy_file, 'w') as f:
            yaml.dump(network_policy, f, default_flow_style=False, sort_keys=False)
        
        logger.info(f"NetworkPolicy YAML saved to {policy_file}")
        
        # Apply policy to Kubernetes cluster
        try:
            with open(policy_file, 'r') as f:
                policy_body = yaml.safe_load(f)
            
            try:
                # Try to get existing policy
                existing_policy = self.networking_v1.read_namespaced_network_policy(
                    name=policy_name,
                    namespace=namespace
                )
                # Update existing policy
                existing_policy.spec = policy_body['spec']
                existing_policy.metadata.labels.update(policy_body['metadata'].get('labels', {}))
                existing_policy.metadata.annotations.update(policy_body['metadata'].get('annotations', {}))
                
                response = self.networking_v1.patch_namespaced_network_policy(
                    name=policy_name,
                    namespace=namespace,
                    body=existing_policy
                )
                logger.info(f"Updated NetworkPolicy {policy_name} in namespace {namespace}")
                
            except ApiException as e:
                if e.status == 404:
                    # Policy doesn't exist, create it
                    response = self.networking_v1.create_namespaced_network_policy(
                        namespace=namespace,
                        body=policy_body
                    )
                    logger.info(f"Created NetworkPolicy {policy_name} in namespace {namespace}")
                else:
                    raise
            
            return {
                'success': True,
                'policy_name': policy_name,
                'policy_file': policy_file,
                'namespace': namespace,
                'status': status
            }
            
        except ApiException as e:
            logger.error(f"Failed to apply NetworkPolicy: {e}")
            return {
                'success': False,
                'error': str(e),
                'policy_file': policy_file
            }
    
    def label_pod_as_compromised(self, pod_name: str, namespace: str) -> bool:
        """Add security-status=compromised label to pod"""
        try:
            pod = self.v1.read_namespaced_pod(name=pod_name, namespace=namespace)
            
            if pod.metadata.labels is None:
                pod.metadata.labels = {}
            
            pod.metadata.labels['security-status'] = 'compromised'
            pod.metadata.labels['quarantine-timestamp'] = datetime.now().strftime('%Y%m%dT%H%M%S')
            
            self.v1.patch_namespaced_pod(
                name=pod_name,
                namespace=namespace,
                body=pod
            )
            
            logger.info(f"Labeled pod {pod_name} as compromised")
            return True
            
        except ApiException as e:
            logger.error(f"Failed to label pod {pod_name}: {e}")
            return False
    
    def notify_and_update_status(self, pod_name: str, namespace: str, 
                                 ip: str, status: str, actions: List[str]):
        """Notify about quarantine action and update status"""
        
        notification = {
            'timestamp': datetime.now().isoformat(),
            'pod_name': pod_name,
            'namespace': namespace,
            'ip': ip,
            'status': status,
            'actions_taken': actions,
            'severity': 'HIGH'
        }
        
        # Save to status file
        status_file = 'quarantine_status.json'
        status_data = []
        
        if os.path.exists(status_file):
            with open(status_file, 'r') as f:
                status_data = json.load(f)
        
        status_data.append(notification)
        
        with open(status_file, 'w') as f:
            json.dump(status_data, f, indent=2)
        
        logger.info(f"Status updated for pod {pod_name}: {status}")
        
        # Send notification (can be extended to webhook, email, etc.)
        self._send_notification(notification)
    
    def _send_notification(self, notification: Dict):
        """Send notification via webhook, email, or logging"""
        logger.warning(f"🚨 QUARANTINE ACTION: {json.dumps(notification, indent=2)}")
        
        # Example webhook notification (uncomment and configure as needed)
        # webhook_url = os.getenv('QUARANTINE_WEBHOOK_URL')
        # if webhook_url:
        #     try:
        #         requests.post(webhook_url, json=notification, timeout=5)
        #     except Exception as e:
        #         logger.error(f"Failed to send webhook notification: {e}")
    
    def quarantine_pod(self, pod_name: str, namespace: str,
                      anomaly_score: float = None,
                      model_prediction: int = None) -> Dict:
        """
        Main method: Complete quarantine process following the specified logic
        
        Logic:
        1. Check whether to block the pod or not
        2. If pod blocked, check if IP blacklisted
        3. Before all, if the pod is blocked, then only blacklist IP
        4. Notify and update the status of the block to blocked in NetworkPolicy
        
        Args:
            pod_name: Name of the pod
            namespace: Namespace of the pod
            anomaly_score: Anomaly score (0-1)
            model_prediction: Model prediction (0=normal, 1=anomaly)
        
        Returns:
            Dictionary with quarantine result
        """
        result = {
            'pod_name': pod_name,
            'namespace': namespace,
            'quarantined': False,
            'actions_taken': [],
            'timestamp': datetime.now().isoformat()
        }
        
        try:
            # Step 1: Check whether to block the pod or not
            should_block, reason = self.check_pod_should_be_blocked(
                pod_name, namespace, anomaly_score, model_prediction
            )
            
            if not should_block:
                result['message'] = f"Pod {pod_name} does not need to be blocked: {reason}"
                logger.info(result['message'])
                return result
            
            result['block_reason'] = reason
            result['actions_taken'].append('block_decision_made')
            
            # Get pod IP
            pod_ip = self.get_pod_ip(pod_name, namespace)
            if not pod_ip:
                result['error'] = "Could not retrieve pod IP address"
                return result
            
            result['pod_ip'] = pod_ip
            
            # Step 3: If pod is blocked, blacklist IP (before checking if already blacklisted)
            if should_block:
                ip_blacklisted = self.blacklist_ip(pod_ip, reason=f"Pod {pod_name} quarantine")
                result['actions_taken'].append('ip_blacklisted')
                result['ip_blacklisted'] = True
            
            # Step 2: Check if IP is already blacklisted (for reporting)
            was_already_blacklisted = self.check_ip_blacklisted(pod_ip)
            result['was_already_blacklisted'] = was_already_blacklisted
            
            # Step 4: Label pod and create/update NetworkPolicy
            if self.label_pod_as_compromised(pod_name, namespace):
                result['actions_taken'].append('pod_labeled')
            
            policy_result = self.create_quarantine_network_policy(
                pod_name, namespace, pod_ip, status="blocked"
            )
            
            if policy_result.get('success'):
                result['actions_taken'].append('network_policy_created')
                result['policy_name'] = policy_result['policy_name']
                result['quarantined'] = True
            
            # Notify and update status
            self.notify_and_update_status(
                pod_name, namespace, pod_ip, "blocked", result['actions_taken']
            )
            
            if result['quarantined']:
                result['message'] = f"Successfully quarantined pod {pod_name}"
                logger.info(result['message'])
            else:
                result['error'] = (f"Partial quarantine for pod {pod_name}: "
                                   f"actions={result['actions_taken']} but NetworkPolicy was not created")
                logger.warning(result['error'])
            
            return result
            
        except Exception as e:
            error_msg = f"Error during quarantine process: {str(e)}"
            logger.error(error_msg, exc_info=True)
            result['error'] = str(e)
            return result


def main():
    """Example usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Kubernetes Pod Quarantine System')
    parser.add_argument('--pod-name', required=True, help='Pod name to quarantine')
    parser.add_argument('--namespace', required=True, help='Namespace of the pod')
    parser.add_argument('--anomaly-score', type=float, help='Anomaly score (0-1)')
    parser.add_argument('--model-prediction', type=int, choices=[0, 1], 
                       help='Model prediction (0=normal, 1=anomaly)')
    parser.add_argument('--kubeconfig', help='Path to kubeconfig file')
    
    args = parser.parse_args()
    
    # Initialize manager
    manager = KubernetesQuarantineManager(kubeconfig_path=args.kubeconfig)
    
    # Execute quarantine
    result = manager.quarantine_pod(
        pod_name=args.pod_name,
        namespace=args.namespace,
        anomaly_score=args.anomaly_score,
        model_prediction=args.model_prediction
    )
    
    # Print result
    print(json.dumps(result, indent=2))
    
    return 0 if result.get('quarantined') else 1


if __name__ == '__main__':
    exit(main())

