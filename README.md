# AWS IAM Policy Checker

A beginner-friendly Python tool for analyzing AWS IAM policy JSON files to detect potentially risky permissions.

## What is AWS IAM?

AWS Identity and Access Management (IAM) is a web service that helps you securely control access to AWS resources. You use IAM to control who is authenticated (signed in) and authorized (has permissions) to use resources.

## Why Least Privilege Matters

The principle of least privilege means granting only the permissions required to perform a task. Overly permissive IAM policies can lead to:
- Unauthorized access to sensitive data
- Accidental deletion or modification of critical resources
- Increased impact if credentials are compromised
- Violations of compliance requirements

## What This Tool Checks

This simple scanner looks for common risky patterns in IAM policies:

1. **Wildcard Actions**: `"Action": "*"` - Grants access to all AWS actions
2. **Wildcard Resources**: `"Resource": "*"` - Applies to all resources
3. **Broad Service Permissions**: 
   - `"Action": "iam:*"` - Full IAM control
   - `"Action": "s3:*"` - Full S3 access
   - Other broad service wildcards (ec2:*, lambda:*, etc.)
4. **Combination Risks**: Both wildcard action and resource together

## Important Notes

⚠️ **This is a learning project, not a production security scanner.**
- It's designed for educational purposes to help students learn about IAM policy analysis
- It does not replace professional security tools or thorough manual review
- It does not validate policy syntax beyond basic JSON parsing
- It does not check for all possible IAM privilege escalation paths
- No real AWS API calls are made - it works purely on JSON files

## Intended Audience

This project is suitable for students and beginners looking to:
- Learn about AWS IAM security concepts
- Practice writing security analysis tools
- Understand common IAM misconfigurations
- Build portfolio pieces for Cloud Security, IT Security, or Cloud working student roles

## Installation

1. Clone this repository
2. Install Python 3.6+
3. (Optional) Create a virtual environment
4. Install dependencies (currently none beyond standard library)

## Usage

Analyze an IAM policy JSON file:

```bash
python main.py examples/safe_policy.json
python main.py examples/risky_policy.json
```

## Example Policies

- `examples/safe_policy.json`: A least-privilege S3 read-only policy
- `examples/risky_policy.json`: An administrator-level policy with wildcards

## Project Structure

```
aws-iam-policy-checker/
├── main.py                 # Entry point
├── policy_checker.py       # Policy analysis logic
├── examples/
│   ├── safe_policy.json    # Example safe policy
│   └── risky_policy.json   # Example risky policy
├── README.md               # This file
├── requirements.txt        # Python dependencies (empty for now)
├── .gitignore              # Git ignore rules
└── .github/
    └── workflows/
        └── python-check.yml # GitHub Actions workflow
```

## GitHub Actions

This repository includes a simple GitHub Actions workflow that:
- Runs on pushes and pull requests
- Sets up Python
- Checks Python syntax with `py_compile`
- Runs the tool on example policies to ensure basic functionality

No AWS credentials are required or used.

## Extending the Project

Ideas for enhancement:
- Add more sophisticated policy analysis (condition keys, not actions)
- Support for AWS managed policy ARNs
- Integration with AWS CLI for fetching real policies
- More detailed risk explanations
- Command-line options for severity levels
- Output formats (JSON, SARIF for GitHub Security)

## License

This project is open source and available for educational use.

---
*Created for educational purposes to demonstrate basic IAM policy analysis concepts.*