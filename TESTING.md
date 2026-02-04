# Testing Guide

Complete guide to start testing the Web Security Scanner.

## Prerequisites

Make sure you have:
- Python 3.7+ installed
- Virtual environment activated
- All dependencies installed

## Quick Start

### 1. Activate Virtual Environment

Every time you start a new terminal session:

```bash
cd /Users/raunakshrestha/sectools
source venv/bin/activate
```

You should see `(venv)` in your prompt.

### 2. Verify Installation

```bash
python scanner.py version
```

Expected output:
```
Security Scanner v1.0.0
Built with ♥ using Typer and Rich
```

### 3. View Available Commands

```bash
python scanner.py --help
```

## Safe Testing Targets

**IMPORTANT**: Only test websites you own or have explicit permission to test.

### Safe Public Targets for Practice

These sites are generally safe for educational testing:

1. **example.com** - Simple test site
2. **testphp.vulnweb.com** - Intentionally vulnerable test site
3. **httpbin.org** - HTTP testing service
4. **Your own local development sites**

## Test Scenarios

### Scenario 1: Quick Security Check

Test security headers on a site:

```bash
python scanner.py scan https://example.com --headers-only
```

**What to look for:**
- Beautiful table showing header status
- Red "Missing" indicators for absent headers
- Green "Present" for configured headers
- Summary showing vulnerability count

### Scenario 2: SSL/TLS Configuration

Check SSL/TLS security:

```bash
python scanner.py scan https://example.com --ssl-only
```

**What to look for:**
- TLS protocol version (TLSv1.3 is good)
- Cipher suite information
- Warnings for weak protocols or ciphers
- ✓ for secure configuration

### Scenario 3: Information Disclosure

Check for exposed files:

```bash
python scanner.py scan https://example.com --info-only
```

**What to look for:**
- Progress bar showing file scanning
- Warnings for exposed files like .env, .git/config
- Server header disclosure
- Technology stack leaks

### Scenario 4: OWASP Vulnerabilities

Test for common web vulnerabilities:

```bash
python scanner.py scan https://example.com --owasp-only
```

**What to look for:**
- XSS vulnerability tests
- SQL injection tests
- Success messages if no issues found
- Warnings for potential vulnerabilities

### Scenario 5: Full Comprehensive Scan

Run all scans:

```bash
python scanner.py scan https://example.com
```

**What to look for:**
- All four scan types executed
- Complete vulnerability summary
- Detailed breakdown by severity

### Scenario 6: Verbose Mode

Get detailed output:

```bash
python scanner.py scan https://example.com -v
```

**What to look for:**
- More detailed logging
- Information about files being checked
- Status codes for requests

### Scenario 7: Export Results

Save findings to JSON:

```bash
python scanner.py scan https://example.com -o my_scan_results.json
```

**What to look for:**
- Scan runs normally
- "Results exported to..." message at the end
- JSON file created in current directory

### Scenario 8: Combined Options

Verbose scan with export:

```bash
python scanner.py scan https://example.com -v -o detailed_scan.json
```

## Understanding the Output

### Color Codes

- **Green ✓**: Success, secure configuration found
- **Yellow !**: Warning, potential issue detected
- **Red ✗**: Error, critical issue or scan failure
- **Blue ℹ**: Information, general status messages

### Severity Levels

- **CRITICAL**: Immediate action required (e.g., exposed .env files)
- **HIGH**: Serious vulnerabilities (e.g., missing HSTS, CSP)
- **MEDIUM**: Important improvements (e.g., missing X-Frame-Options)
- **LOW**: Minor issues (e.g., server version disclosure)

### Output Sections

1. **Security Notice**: Legal disclaimer (always shown)
2. **Scan Header**: Target and timestamp
3. **Scan Results**: Individual scan outputs with tables/progress
4. **Summary**: Vulnerability counts by severity
5. **Details Table**: Complete list of findings
6. **Export Message**: Confirmation if -o used

## Verifying JSON Output

Check the exported JSON:

```bash
cat test_results.json | python -m json.tool
```

Or with jq (if installed):

```bash
cat test_results.json | jq .
```

JSON structure:
```json
{
  "target": "https://example.com",
  "scan_time": "2026-02-04T12:00:00",
  "vulnerabilities": [
    {
      "severity": "HIGH",
      "type": "Security Headers",
      "description": "...",
      "details": {...}
    }
  ]
}
```

## Common Testing Workflows

### Before Testing a New Site

```bash
# 1. Quick header check
python scanner.py scan https://newsite.com --headers-only

# 2. SSL verification
python scanner.py scan https://newsite.com --ssl-only

# 3. Full scan with report
python scanner.py scan https://newsite.com -v -o newsite_scan.json
```

### Regular Security Monitoring

```bash
# Weekly scan with timestamped results
python scanner.py scan https://mysite.com -o "scan_$(date +%Y%m%d).json"
```

### Bug Bounty / Pentest Workflow

```bash
# 1. Information gathering
python scanner.py scan https://target.com --info-only -v -o info_disco.json

# 2. Security posture
python scanner.py scan https://target.com --headers-only -o headers.json
python scanner.py scan https://target.com --ssl-only -o ssl.json

# 3. Vulnerability testing
python scanner.py scan https://target.com --owasp-only -v -o owasp.json

# 4. Comprehensive scan
python scanner.py scan https://target.com -v -o full_scan.json
```

## Troubleshooting

### Issue: Command Not Found

```bash
# Solution: Activate virtual environment
source venv/bin/activate
```

### Issue: Connection Timeout

```bash
# The site might be slow or blocking automated tools
# Try with a longer timeout or different target
```

### Issue: SSL Errors

```bash
# Some sites have SSL issues - this is actually what we're testing for!
# Check the error message for details
```

### Issue: Permission Denied

```bash
# Make sure the script is executable
chmod +x scanner.py
```

### Issue: Module Not Found

```bash
# Reinstall dependencies
pip install -r requirements.txt
```

## Next Steps

Once comfortable with testing:

1. **Test Your Own Sites**: Scan your personal projects or work sites (with permission)
2. **Compare Results**: Run scans over time to track security improvements
3. **Integrate into CI/CD**: Add security scanning to your deployment pipeline
4. **Customize**: Extend the scanner with additional checks
5. **Report Findings**: Use JSON export for documentation and tracking

## Best Practices

1. ✅ Always get written permission before testing
2. ✅ Start with less intrusive scans (headers, SSL)
3. ✅ Use verbose mode to understand what's happening
4. ✅ Export results for documentation
5. ✅ Verify findings manually
6. ❌ Never test production systems without approval
7. ❌ Don't scan aggressively or too frequently
8. ❌ Don't share vulnerabilities publicly before responsible disclosure

## Practice Exercises

### Exercise 1: Basic Scan
- Scan example.com with all default options
- Identify how many vulnerabilities were found
- Understand the severity levels

### Exercise 2: Compare Sites
- Scan example.com and google.com for headers
- Compare which site has better security headers
- Export both results

### Exercise 3: Full Assessment
- Pick a safe target (your own site or test site)
- Run all four scan types individually
- Run a full scan and compare results
- Export to JSON and analyze the structure

### Exercise 4: Automation
- Create a bash script to scan multiple targets
- Save results with timestamps
- Use jq to extract high-severity findings

## Getting Help

If you encounter issues:

1. Check this testing guide
2. Review EXAMPLES.md for more examples
3. Check FEATURES.md to understand capabilities
4. Run commands with --help flag
5. Review error messages carefully

## Safety Reminders

- This tool is for **authorized security testing only**
- Unauthorized testing may be **illegal**
- Always follow **responsible disclosure** practices
- Respect **scope limitations** in engagements
- Use this tool **ethically and legally**
