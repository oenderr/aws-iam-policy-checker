#!/usr/bin/env python3
"""
AWS IAM Policy Checker - Policy Analysis Logic
Detects risky permissions in IAM policies.
"""

class PolicyChecker:
    def __init__(self):
        # Define risky patterns
        self.risky_actions = [
            "*",  # Wildcard action
            "iam:*",  # Full IAM access
            "s3:*",   # Full S3 access
            "ec2:*",  # Full EC2 access
            "lambda:*", # Full Lambda access
        ]
        # Note: We could expand this list based on common risky services

    def check_policy(self, policy):
        """
        Analyze an IAM policy document and return a list of findings.
        Each finding is a dict with keys: 'type', 'description', 'details'.
        """
        findings = []

        if not isinstance(policy, dict) or 'Statement' not in policy:
            findings.append({
                'type': 'Invalid Policy',
                'description': 'Policy is not a valid IAM policy document.',
                'details': 'Missing \"Statement\" key or not a dictionary.'
            })
            return findings

        statements = policy['Statement']
        if not isinstance(statements, list):
            statements = [statements]

        for i, statement in enumerate(statements):
            if not isinstance(statement, dict):
                continue

            # Check Effect (though we focus on Allow statements for risky permissions)
            effect = statement.get('Effect', '').upper()
            if effect != 'ALLOW':
                # We only worry about Allow statements for privilege escalation
                continue

            actions = statement.get('Action', [])
            resources = statement.get('Resource', [])

            # Normalize to lists
            if isinstance(actions, str):
                actions = [actions]
            if isinstance(resources, str):
                resources = [resources]

            # Check for risky actions
            for action in actions:
                if self._is_risky_action(action):
                    findings.append({
                        'type': 'Risky Action',
                        'description': f'Overly permissive action detected: {action}',
                        'details': f'Statement #{i+1} grants action "{action}" which may allow excessive permissions.'
                    })

            # Check for wildcard resources
            if "*" in resources:
                findings.append({
                    'type': 'Wildcard Resource',
                    'description': 'Resource set to \"*\" (all resources)',
                    'details': f'Statement #{i+1} applies to all resources, which is overly permissive.'
                })

            # Check for combinations that are especially risky
            # For example, wildcard action with wildcard resource is particularly dangerous
            if "*" in actions and "*" in resources:
                findings.append({
                    'type': 'Wildcard Action and Resource',
                    'description': 'Both action and resource are wildcards (\"*\")',
                    'details': f'Statement #{i+1} grants full administrative access.'
                })

        return findings

    def _is_risky_action(self, action):
        """
        Check if an action matches any of our risky patterns.
        """
        action_lower = action.lower().strip()
        for pattern in self.risky_actions:
            if pattern.lower() == action_lower:
                return True
        return False