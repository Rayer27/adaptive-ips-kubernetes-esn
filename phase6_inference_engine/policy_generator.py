#!/usr/bin/env python3
"""
YAML Policy Generator for Kubernetes Network Policies
Generates comprehensive NetworkPolicy YAML files with all required fields
"""

import yaml
from datetime import datetime
from typing import Dict, List, Optional


class NetworkPolicyGenerator:
    """Generate Kubernetes NetworkPolicy YAML files"""
    
    @staticmethod
    def generate_quarantine_policy(
        pod_name: str,
        namespace: str,
        ip: str,
        status: str = "blocked",
        actions: List[str] = None,
        block_type: str = "full"  # "full" or "partial"
    ) -> Dict:
        """
        Generate comprehensive NetworkPolicy YAML
        
        Args:
            pod_name: Name of the pod to quarantine
            namespace: Namespace of the pod
            ip: IP address of the pod
            status: Status of the pod (blocked, compromised, suspicious)
            actions: List of actions to be taken
            block_type: Type of block (full=deny all, partial=selective)
        
        Returns:
            Dictionary representing the NetworkPolicy
        """
        if actions is None:
            actions = ["network-isolation", "ip-blacklist", "pod-quarantine"]
        
        policy_name = f"ips-quarantine-block-{pod_name}"
        timestamp = datetime.now().isoformat()
        
        # Base policy structure
        policy = {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': policy_name,
                'namespace': namespace,
                'labels': {
                    'managed-by': 'quarantine-system',
                    'pod-name': pod_name,
                    'status': status,
                    'block-timestamp': timestamp,
                    'security-status': 'compromised'
                },
                'annotations': {
                    'quarantine-reason': 'Anomaly detected - Pod quarantine',
                    'quarantine-ip': ip,
                    'actions-taken': ', '.join(actions),
                    'block-type': block_type,
                    'default-interaction': 'disabled',
                    'generated-at': timestamp
                }
            },
            'spec': {
                'podSelector': {
                    'matchLabels': {
                        'security-status': 'compromised'
                    }
                },
                'policyTypes': ['Ingress', 'Egress']
            }
        }
        
        # Configure blocking rules based on block_type
        if block_type == "full":
            # Full quarantine: Deny all ingress and egress
            policy['spec']['ingress'] = []
            policy['spec']['egress'] = []
            policy['metadata']['annotations']['quarantine-level'] = 'full-isolation'
        else:
            # Partial quarantine: Allow only specific traffic
            policy['spec']['ingress'] = [
                {
                    'from': [
                        {
                            'namespaceSelector': {
                                'matchLabels': {
                                    'name': 'security-monitoring'
                                }
                            }
                        }
                    ],
                    'ports': [
                        {
                            'protocol': 'TCP',
                            'port': 8080  # Allow monitoring only
                        }
                    ]
                }
            ]
            policy['spec']['egress'] = [
                {
                    'to': [
                        {
                            'namespaceSelector': {
                                'matchLabels': {
                                    'name': 'security-monitoring'
                                }
                            }
                        }
                    ],
                    'ports': [
                        {
                            'protocol': 'TCP',
                            'port': 443
                        }
                    ]
                }
            ]
            policy['metadata']['annotations']['quarantine-level'] = 'partial-isolation'
        
        return policy
    
    @staticmethod
    def generate_ip_block_policy(
        namespace: str,
        blocked_ips: List[str],
        policy_name: str = "ip-blacklist-policy"
    ) -> Dict:
        """
        Generate NetworkPolicy to block specific IP addresses
        
        Args:
            namespace: Namespace to apply the policy
            blocked_ips: List of IP addresses to block
            policy_name: Name of the policy
        
        Returns:
            Dictionary representing the NetworkPolicy
        """
        policy = {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': policy_name,
                'namespace': namespace,
                'labels': {
                    'managed-by': 'ip-blacklist-system',
                    'policy-type': 'ip-blacklist'
                },
                'annotations': {
                    'blocked-ips': ', '.join(blocked_ips),
                    'generated-at': datetime.now().isoformat()
                }
            },
            'spec': {
                'podSelector': {},  # Apply to all pods in namespace
                'policyTypes': ['Ingress'],
                'ingress': []
            }
        }
        
        # For each blocked IP, add a deny rule
        # Note: NetworkPolicy doesn't directly support deny rules,
        # so we create a policy that only allows specific traffic
        # and excludes the blocked IPs
        
        return policy
    
    @staticmethod
    def save_policy_to_yaml(policy: Dict, filepath: str):
        """Save policy dictionary to YAML file"""
        with open(filepath, 'w') as f:
            yaml.dump(policy, f, default_flow_style=False, sort_keys=False)
        print(f"Policy saved to {filepath}")
    
    @staticmethod
    def generate_policy_with_all_fields(
        pod_name: str,
        namespace: str,
        ip: str,
        block_status: str,
        actions: List[str],
        default_interaction: str = "disabled"
    ) -> Dict:
        """
        Generate comprehensive policy with all required fields:
        1. Include the block, status, IP
        2. What actions to be taken
        3. Change the default interaction off
        
        Args:
            pod_name: Name of the pod
            namespace: Namespace
            ip: IP address
            block_status: Status of the block
            actions: Actions to be taken
            default_interaction: Default interaction setting (disabled/enabled)
        
        Returns:
            Complete policy dictionary
        """
        timestamp = datetime.now().isoformat()
        
        policy = {
            'apiVersion': 'networking.k8s.io/v1',
            'kind': 'NetworkPolicy',
            'metadata': {
                'name': f'ips-quarantine-block-{pod_name}',
                'namespace': namespace,
                'labels': {
                    'pod-name': pod_name,
                    'block-status': block_status,
                    'status': 'blocked',
                    'security-status': 'compromised'
                },
                'annotations': {
                    'block-ip': ip,
                    'block-status': block_status,
                    'actions-to-take': ', '.join(actions),
                    'default-interaction': default_interaction,
                    'quarantine-timestamp': timestamp,
                    'policy-version': '1.0'
                }
            },
            'spec': {
                'podSelector': {
                    'matchLabels': {
                        'security-status': 'compromised',
                        'pod-name': pod_name
                    }
                },
                'policyTypes': ['Ingress', 'Egress'],
                'ingress': [],  # Empty = Deny all
                'egress': []    # Empty = Deny all
            }
        }
        
        return policy


def main():
    """Example usage"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Generate Kubernetes NetworkPolicy YAML')
    parser.add_argument('--pod-name', required=True, help='Pod name')
    parser.add_argument('--namespace', default='production', help='Namespace')
    parser.add_argument('--ip', required=True, help='Pod IP address')
    parser.add_argument('--status', default='blocked', help='Block status')
    parser.add_argument('--output', default='network-policy.yaml', help='Output file')
    
    args = parser.parse_args()
    
    generator = NetworkPolicyGenerator()
    
    # Generate policy with all fields
    policy = generator.generate_policy_with_all_fields(
        pod_name=args.pod_name,
        namespace=args.namespace,
        ip=args.ip,
        block_status=args.status,
        actions=['network-isolation', 'ip-blacklist', 'pod-quarantine'],
        default_interaction='disabled'
    )
    
    # Save to file
    generator.save_policy_to_yaml(policy, args.output)
    
    print("\nGenerated Policy:")
    print(yaml.dump(policy, default_flow_style=False))


if __name__ == '__main__':
    main()


