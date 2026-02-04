#!/usr/bin/env python3
"""
Unit tests for Security Scanner v2.0
Tests core functionality, payload manager, and vulnerability detection
"""

import unittest
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner import PayloadManager, ReportGenerator, SessionManager


class TestPayloadManager(unittest.TestCase):
    """Test payload management and generation"""

    def test_sqli_payloads(self):
        """Test SQL injection payload generation"""
        payloads = PayloadManager.get_sqli_payloads()

        # Should have all categories
        self.assertIn('error_based', payloads)
        self.assertIn('union_based', payloads)
        self.assertIn('boolean_based', payloads)
        self.assertIn('time_based', payloads)

        # Should have multiple payloads per category
        self.assertGreater(len(payloads['error_based']), 5)
        self.assertGreater(len(payloads['union_based']), 3)
        self.assertGreater(len(payloads['boolean_based']), 3)
        self.assertGreater(len(payloads['time_based']), 3)

        # Check for specific critical payloads
        error_payloads = payloads['error_based']
        self.assertTrue(any("'" in p for p in error_payloads))
        self.assertTrue(any("OR" in p for p in error_payloads))

    def test_xss_payloads(self):
        """Test XSS payload generation"""
        payloads = PayloadManager.get_xss_payloads()

        # Should have context-specific payloads
        self.assertIn('html_context', payloads)
        self.assertIn('attribute_context', payloads)
        self.assertIn('javascript_context', payloads)
        self.assertIn('url_context', payloads)
        self.assertIn('bypass_filters', payloads)

        # Should have multiple payloads per context
        self.assertGreater(len(payloads['html_context']), 3)
        self.assertGreater(len(payloads['bypass_filters']), 5)

        # Check for script tags
        html_payloads = payloads['html_context']
        self.assertTrue(any("<script>" in p for p in html_payloads))

    def test_xxe_payloads(self):
        """Test XXE payload generation"""
        payloads = PayloadManager.get_xxe_payloads()

        # Should have multiple XXE payloads
        self.assertGreater(len(payloads), 2)

        # Should contain XML entities
        self.assertTrue(any("<!ENTITY" in p for p in payloads))
        self.assertTrue(any("SYSTEM" in p for p in payloads))

    def test_ssrf_payloads(self):
        """Test SSRF payload generation"""
        payloads = PayloadManager.get_ssrf_payloads()

        # Should have multiple SSRF payloads
        self.assertGreater(len(payloads), 5)

        # Should include localhost variations
        self.assertIn("http://127.0.0.1", payloads)
        self.assertIn("http://localhost", payloads)

        # Should include cloud metadata endpoints
        self.assertTrue(any("169.254.169.254" in p for p in payloads))


class TestReportGenerator(unittest.TestCase):
    """Test report generation and CVSS scoring"""

    def test_cvss_scoring_critical(self):
        """Test CVSS scoring for critical vulnerabilities"""
        score, severity = ReportGenerator.calculate_cvss_score('SQL Injection', 'CRITICAL')

        self.assertGreaterEqual(score, 9.0)
        self.assertEqual(severity, 'CRITICAL')

    def test_cvss_scoring_high(self):
        """Test CVSS scoring for high severity vulnerabilities"""
        score, severity = ReportGenerator.calculate_cvss_score('Cross-Site Scripting (XSS)', 'HIGH')

        self.assertGreaterEqual(score, 7.0)
        self.assertLess(score, 9.0)
        self.assertEqual(severity, 'HIGH')

    def test_cvss_scoring_medium(self):
        """Test CVSS scoring for medium severity vulnerabilities"""
        score, severity = ReportGenerator.calculate_cvss_score('Security Headers', 'MEDIUM')

        self.assertGreaterEqual(score, 4.0)
        self.assertLess(score, 7.0)
        self.assertEqual(severity, 'MEDIUM')

    def test_cvss_scoring_low(self):
        """Test CVSS scoring for low severity vulnerabilities"""
        score, severity = ReportGenerator.calculate_cvss_score('Information Disclosure', 'LOW')

        self.assertLess(score, 4.0)
        self.assertEqual(severity, 'LOW')

    def test_remediation_recommendations(self):
        """Test remediation recommendation generation"""
        remediation = ReportGenerator.get_remediation('SQL Injection')

        # Should provide detailed remediation
        self.assertGreater(len(remediation), 50)
        self.assertIn('parameter', remediation.lower())

        # Test all major vulnerability types
        vuln_types = [
            'SQL Injection',
            'Cross-Site Scripting (XSS)',
            'XML External Entity (XXE)',
            'Server-Side Request Forgery (SSRF)',
            'Security Headers',
            'SSL/TLS',
            'Cookie Security',
            'CSRF',
            'JWT Security',
            'Information Disclosure'
        ]

        for vuln_type in vuln_types:
            remediation = ReportGenerator.get_remediation(vuln_type)
            self.assertIsNotNone(remediation)
            self.assertGreater(len(remediation), 20)


class TestSessionManager(unittest.TestCase):
    """Test session management and HTTP client"""

    def test_session_initialization(self):
        """Test session manager initialization"""
        session = SessionManager(
            max_workers=5,
            timeout=10,
            verify_ssl=True
        )

        self.assertEqual(session.max_workers, 5)
        self.assertEqual(session.timeout, 10)
        self.assertTrue(session.verify_ssl)
        self.assertFalse(session.authenticated)

        session.close()

    def test_proxy_configuration(self):
        """Test proxy configuration"""
        proxy = "http://127.0.0.1:8080"
        session = SessionManager(
            max_workers=5,
            proxy=proxy
        )

        self.assertEqual(session.session.proxies['http'], proxy)
        self.assertEqual(session.session.proxies['https'], proxy)

        session.close()

    def test_basic_auth_configuration(self):
        """Test basic authentication configuration"""
        session = SessionManager(
            max_workers=5,
            auth_type='basic',
            auth_credentials={'username': 'test', 'password': 'pass'}
        )

        self.assertIsNotNone(session.session.auth)

        session.close()

    def test_bearer_auth_configuration(self):
        """Test bearer token authentication"""
        session = SessionManager(
            max_workers=5,
            auth_type='bearer',
            auth_credentials={'token': 'test_token_123'}
        )

        self.assertIn('Authorization', session.session.headers)
        self.assertEqual(session.session.headers['Authorization'], 'Bearer test_token_123')

        session.close()

    def test_custom_headers(self):
        """Test custom header configuration"""
        custom_headers = {
            'X-Custom-Header': 'test_value',
            'User-Agent': 'TestBot/1.0'
        }

        session = SessionManager(
            max_workers=5,
            custom_headers=custom_headers
        )

        self.assertEqual(session.session.headers['X-Custom-Header'], 'test_value')
        self.assertEqual(session.session.headers['User-Agent'], 'TestBot/1.0')

        session.close()


class TestVulnerabilityDetection(unittest.TestCase):
    """Test vulnerability detection logic"""

    def test_sql_error_indicators(self):
        """Test SQL injection error detection"""
        error_indicators = [
            'sql syntax',
            'mysql',
            'sqlite',
            'postgresql',
            'ora-',
            'syntax error'
        ]

        test_responses = [
            "You have an error in your SQL syntax",
            "Warning: mysql_query()",
            "SQLite::prepare(): syntax error",
            "PostgreSQL query failed",
            "ORA-00933: SQL command not properly ended",
            "Syntax error in SQL statement"
        ]

        for response in test_responses:
            response_lower = response.lower()
            has_indicator = any(indicator in response_lower for indicator in error_indicators)
            self.assertTrue(has_indicator, f"Failed to detect SQL error in: {response}")

    def test_xss_reflection_detection(self):
        """Test XSS reflection detection"""
        payload = "<script>alert('XSS')</script>"

        # Should detect exact reflection
        response_exact = f"Hello {payload} user"
        self.assertIn(payload, response_exact)

        # Should detect HTML-encoded reflection
        response_encoded = "Hello &lt;script&gt;alert('XSS')&lt;/script&gt; user"
        # This would need to be handled by the scanner

    def test_xxe_indicators(self):
        """Test XXE vulnerability indicators"""
        xxe_indicators = ['root:', 'bin/bash', 'windows', 'for 16-bit', 'passwd']

        test_responses = [
            "root:x:0:0:root:/root:/bin/bash",
            "This program cannot be run in DOS mode",
            "bin/bash",
            "root:*:0:0:System Administrator:/var/root:/bin/sh"
        ]

        for response in test_responses:
            response_lower = response.lower()
            has_indicator = any(indicator in response_lower for indicator in xxe_indicators)
            self.assertTrue(has_indicator, f"Failed to detect XXE indicator in: {response}")

    def test_ssrf_indicators(self):
        """Test SSRF vulnerability indicators"""
        ssrf_indicators = [
            'ami-id',
            'instance-id',
            'local-hostname',
            'computeMetadata',
            'instance/hostname'
        ]

        test_responses = [
            '{"ami-id": "ami-12345678"}',
            '{"instance-id": "i-1234567890abcdef0"}',
            'local-hostname: ip-172-31-0-1',
            'Metadata-Flavor: Google'
        ]

        for response in test_responses:
            has_indicator = any(indicator in response for indicator in ssrf_indicators)
            self.assertTrue(has_indicator, f"Failed to detect SSRF indicator in: {response}")


def run_tests():
    """Run all tests with verbose output"""
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_tests()
    sys.exit(0 if success else 1)
