Security testing examples for authorized penetration testing.
**IMPORTANT**: This tool is for authorized security testing only. Only use on systems you have explicit permission to test. Unauthorized security testing may be illegal and unethical.

## Legal Notice

The developers of this tool are not responsible for any misuse or damage caused by this program. This tool is provided for educational and authorized testing purposes only.

### 1. Setup (First Time)

```bash
# Run the setup script
./setup.sh

# Or manually:
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Activate Environment

Every time you use the scanner, activate the virtual environment first:

```bash
source venv/bin/activate
```

## Common Scanning Scenarios

### Quick Security Assessment (NEW in v2.0)

Perform a fast scan with core security checks:

```bash
python scanner.py scan https://target.com --quick
```

### Standard Full Scan (NEW in v2.0)

Complete scan with all modules (recommended):

```bash
python scanner.py scan https://target.com
```

### Deep Comprehensive Scan (NEW in v2.0)

Thorough scan with deep crawling:

```bash
python scanner.py scan https://target.com --deep
```

### Generate HTML Report (NEW in v2.0)

Professional HTML report with CVSS scoring:

```bash
python scanner.py scan https://target.com --html-report report.html
```

### Generate PDF Report (NEW in v2.0)

Executive PDF report for stakeholders:

```bash
python scanner.py scan https://target.com --pdf-report report.pdf
```

### All Formats Export (NEW in v2.0)

Save results in JSON, HTML, and PDF:

```bash
python scanner.py scan https://target.com -o scan.json --html-report report.html --pdf-report report.pdf
```

### Header-Only Quick Check

Fast scan to check security headers:

```bash
python scanner.py scan https://target.com --headers-only
```

### SSL/TLS Configuration Check

Check SSL/TLS security:

```bash
python scanner.py scan https://target.com --ssl-only
```

### Verbose Output

Get detailed information about scanning process:

```bash
python scanner.py scan https://target.com -v
```

### Multiple Scans with Reports

Scan and save results with timestamp:

```bash
python scanner.py scan https://target.com --deep -o "scan_$(date +%Y%m%d_%H%M%S).json"
```

### Check Version

Display version information:

```bash
python scanner.py version
```

## Pentesting Workflow Examples

### 1. Initial Reconnaissance (ENHANCED in v2.0)

```bash
# Quick scan with crawling to discover endpoints
python scanner.py scan https://target.com --quick -v

# Check what's exposed
python scanner.py scan https://target.com --info-only -v

# Check SSL/TLS configuration
python scanner.py scan https://target.com --ssl-only
```

### 2. Vulnerability Discovery (NEW in v2.0)

```bash
# Advanced SQL injection testing
python scanner.py scan https://target.com --advanced-sqli --crawl-depth 2 -v

# Comprehensive XSS testing
python scanner.py scan https://target.com --advanced-xss --crawl-depth 2 -v

# Test for XXE and SSRF
python scanner.py scan https://target.com --xxe --ssrf -v
```

### 3. Authentication Testing (NEW in v2.0)

```bash
# Cookie security and CSRF protection
python scanner.py scan https://target.com --cookies --csrf -v

# JWT security analysis
python scanner.py scan https://target.com --jwt -v
```

### 4. Comprehensive Scan with Professional Report (NEW in v2.0)

```bash
# Full deep scan with all report formats
python scanner.py scan https://target.com --deep -v \
  -o target_scan.json \
  --html-report target_report.html \
  --pdf-report target_report.pdf
```

## New in v2.0 - Advanced Features

### Advanced SQL Injection Testing

Test with multiple techniques (error-based, boolean-based, time-based):

```bash
# Full SQL injection testing
python scanner.py scan https://target.com --advanced-sqli --crawl-depth 2 -v
```

### Advanced XSS Detection

Test XSS in multiple contexts (HTML, attribute, JavaScript, filter bypasses):

```bash
# Comprehensive XSS testing
python scanner.py scan https://target.com --advanced-xss --crawl-depth 2 -v
```

### XXE Vulnerability Testing

Test for XML External Entity vulnerabilities:

```bash
# XXE testing
python scanner.py scan https://api.target.com --xxe -v
```

### SSRF Detection

Test for Server-Side Request Forgery:

```bash
# SSRF testing
python scanner.py scan https://target.com --ssrf -v
```

### Cookie Security Analysis

Analyze cookie security flags:

```bash
# Cookie security testing
python scanner.py scan https://target.com --cookies -v
```

### CSRF Protection Testing

Check for anti-CSRF tokens in forms:

```bash
# CSRF testing (requires crawling to find forms)
python scanner.py scan https://target.com --crawl --csrf -v
```

### JWT Security Analysis

Analyze JWT tokens for security issues:

```bash
# JWT testing
python scanner.py scan https://api.target.com --jwt -v
```

### Custom Crawl Configuration

Control crawling depth and speed:

```bash
# Deep crawl with slower rate
python scanner.py scan https://target.com --crawl-depth 3 --delay 1.0 -v

# Fast shallow crawl
python scanner.py scan https://target.com --crawl-depth 1 --delay 0.2
```

### 4. Batch Scanning Multiple Targets

Create a simple bash script:

```bash
#!/bin/bash
# scan_multiple.sh

TARGETS=(
    "https://site1.com"
    "https://site2.com"
    "https://site3.com"
)

for target in "${TARGETS[@]}"; do
    echo "Scanning $target..."
    python scanner.py scan "$target" -o "${target//https:\/\//}_report.json"
    echo "---"
done
```

## Understanding the Output

### Severity Levels

- **CRITICAL**: Immediate action required (e.g., exposed .env files, SQL injection)
- **HIGH**: Serious vulnerabilities (e.g., missing HSTS, CSP)
- **MEDIUM**: Important security improvements (e.g., missing X-Frame-Options)
- **LOW**: Minor issues (e.g., server version disclosure)

### Color Coding

- Red [!]: Errors or critical issues
- Yellow [~]: Warnings or findings
- Green [+]: Positive findings or success
- Blue [*]: Informational messages

## Advanced Usage

### Testing Specific Vulnerabilities

```bash
# Focus on XSS and SQLi testing
python scanner.py scan https://target.com --owasp-only -v

# Check for exposed sensitive files
python scanner.py scan https://target.com --info-only -v
```

### Combining with Other Tools

```bash
# Use with nmap for comprehensive assessment
nmap -p 80,443 target.com
python scanner.py scan https://target.com

# Pipe output to file
python scanner.py scan https://target.com | tee scan_output.txt
```

## Real-World Scenarios

### Before Deployment Checklist

```bash
# 1. Check SSL configuration
python scanner.py scan https://staging.myapp.com --ssl-only

# 2. Verify security headers
python scanner.py scan https://staging.myapp.com --headers-only

# 3. Check for exposed files
python scanner.py scan https://staging.myapp.com --info-only

# 4. Full scan before go-live
python scanner.py scan https://staging.myapp.com -o pre_deploy_scan.json
```

### Bug Bounty Workflow

```bash
# 1. Information gathering
python scanner.py scan https://target.com --info-only -v -o info_disco.json

# 2. Look for low-hanging fruit
python scanner.py scan https://target.com --owasp-only -v

# 3. Comprehensive scan
python scanner.py scan https://target.com -v -o full_scan.json
```

### Regular Security Monitoring

Set up a cron job to scan regularly:

```bash
# Add to crontab (crontab -e)
# Run security scan every Monday at 2 AM
0 2 * * 1 cd /path/to/sectools && source venv/bin/activate && python scanner.py scan https://mysite.com -o "weekly_scan_$(date +\%Y\%m\%d).json"
```

## Interpreting JSON Output

The JSON output contains structured data about findings:

```json
{
  "target": "https://example.com",
  "scan_time": "2026-02-04T10:30:00",
  "vulnerabilities": [
    {
      "severity": "HIGH",
      "type": "Security Headers",
      "description": "HSTS not set - vulnerable to downgrade attacks",
      "details": {
        "header": "Strict-Transport-Security"
      }
    }
  ]
}
```

You can process this with tools like `jq`:

```bash
# Extract only critical and high severity issues
cat report.json | jq '.vulnerabilities[] | select(.severity == "CRITICAL" or .severity == "HIGH")'

# Count vulnerabilities by severity
cat report.json | jq '.vulnerabilities | group_by(.severity) | map({severity: .[0].severity, count: length})'
```

## Tips and Best Practices

1. **Always get authorization** before scanning any target
2. **Use verbose mode (-v)** when troubleshooting or doing detailed analysis
3. **Save results** with -o for documentation and tracking over time
4. **Start with specific scans** (--headers-only, --ssl-only) before full scans
5. **Compare results** over time to track security improvements
6. **Respect rate limits** and target resources
7. **Document your findings** and follow responsible disclosure

## Troubleshooting

### Connection Timeouts

```bash
# Some sites may be slow, the scanner has built-in timeouts
# If you get timeouts, the site might be blocking automated tools
```

### False Positives

```bash
# Use -v to see detailed output and verify findings manually
python scanner.py scan https://target.com -v
```

### Permissions Issues

```bash
# Make sure scripts are executable
chmod +x scanner.py setup.sh
```
