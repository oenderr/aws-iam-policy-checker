#!/usr/bin/env python3
"""
AWS IAM Policy Checker - Main Entry Point
Analyzes IAM policies for risky permissions.
"""

import json
import sys
from policy_checker import PolicyChecker

def load_policy(file_path):
    """Load and parse JSON policy from file."""
    try:
        with open(file_path, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in '{file_path}': {e}")
        sys.exit(1)

def main():
    if len(sys.argv) != 2:
        print("Usage: python main.py <policy_file.json>")
        sys.exit(1)

    policy_file = sys.argv[1]
    policy = load_policy(policy_file)

    checker = PolicyChecker()
    findings = checker.check_policy(policy)

    if not findings:
        print("No risky permissions detected.")
        return

    print("Risky Permissions Detected:")
    print("=" * 50)
    for finding in findings:
        print(f"[!] {finding['type']}: {finding['description']}")
        if 'details' in finding:
            print(f"    Details: {finding['details']}")
        print()

    print("Summary:")
    print(f"Total risky findings: {len(findings)}")

if __name__ == "__main__":
    main()