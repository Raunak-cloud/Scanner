#!/usr/bin/env python3
"""
Integration tests for Security Scanner v2.0
Tests against known vulnerable applications (requires setup)

To run these tests:
1. Set up DVWA: docker run --rm -it -p 80:80 vulnerables/web-dvwa
2. Set environment variable: export TEST_TARGET=http://localhost
3. Run: python tests/test_integration.py
"""

import unittest
import os
import sys
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from scanner import SecurityScanner, PayloadManager


class TestIntegrationDVWA(unittest.TestCase):
    """Integration tests against DVWA (Damn Vulnerable Web Application)"""

    @classmethod
    def setUpClass(cls):
        """Setup test target"""
        cls.test_target = os.getenv('TEST_TARGET')

        if not cls.test_target:
            raise unittest.SkipTest(
                "TEST_TARGET environment variable not set. "
                "Set it to your test target (e.g., export TEST_TARGET=http://localhost)"
            )

    def test_scanner_initialization(self):
        """Test scanner can be initialized with target"""
        scanner = SecurityScanner(
            self.test_target,
            verbose=False,
            threads=3,
            timeout=5
        )

        self.assertEqual(scanner.target_url, self.test_target)
        self.assertEqual(scanner.threads, 3)
        self.session_manager.close()

    def test_basic_crawling(self):
        """Test basic web crawling functionality"""
        scanner = SecurityScanner(
            self.test_target,
            verbose=False,
            crawl_depth=1,
            threads=3
        )

        results = scanner.crawl_site()

        # Should discover some URLs
        self.assertGreater(len(results['urls']), 0)

        # Should have crawl stats
        self.assertIn('crawl_stats', results)
        self.assertGreater(results['crawl_stats']['total_urls'], 0)

        scanner.session_manager.close()

    def test_ssl_scan(self):
        """Test SSL/TLS scanning"""
        # Only test HTTPS targets
        if self.test_target.startswith('https://'):
            scanner = SecurityScanner(
                self.test_target,
                verbose=False
            )

            results = scanner.scan_ssl_tls()

            # Should get SSL information
            self.assertIsInstance(results, dict)

            scanner.session_manager.close()

    def test_security_headers_scan(self):
        """Test security headers detection"""
        scanner = SecurityScanner(
            self.test_target,
            verbose=False
        )

        results = scanner.scan_security_headers()

        # Should return header information
        self.assertIsInstance(results, dict)
        self.assertIn('headers', results)

        scanner.session_manager.close()


class TestPerformance(unittest.TestCase):
    """Test performance and threading"""

    def test_parallel_execution(self):
        """Test parallel request execution"""
        test_target = os.getenv('TEST_TARGET', 'http://example.com')

        scanner = SecurityScanner(
            test_target,
            verbose=False,
            threads=5,
            timeout=5
        )

        # Create test cases
        test_cases = [
            {'id': i, 'url': f"{test_target}/?test={i}"}
            for i in range(10)
        ]

        def test_function(test_case):
            return test_case['id']

        # Execute in parallel
        results = scanner.execute_parallel_requests(test_cases, test_function)

        # Should have results
        self.assertGreater(len(results), 0)

        scanner.session_manager.close()

    def test_retry_logic(self):
        """Test request retry with exponential backoff"""
        test_target = os.getenv('TEST_TARGET', 'http://example.com')

        scanner = SecurityScanner(
            test_target,
            verbose=False,
            timeout=2
        )

        # Test with valid URL (should succeed)
        response = scanner.make_request_with_retry('GET', test_target)
        self.assertIsNotNone(response)

        # Test with invalid URL (should fail gracefully after retries)
        response = scanner.make_request_with_retry('GET', 'http://invalid.localhost.test.invalid', max_retries=2)
        self.assertIsNone(response)

        scanner.session_manager.close()


class TestAuthenticationFeatures(unittest.TestCase):
    """Test authentication handling"""

    def test_basic_auth_setup(self):
        """Test basic authentication configuration"""
        test_target = os.getenv('TEST_TARGET', 'http://example.com')

        scanner = SecurityScanner(
            test_target,
            auth_type='basic',
            auth_credentials={'username': 'test', 'password': 'pass'}
        )

        # Should have auth configured
        self.assertIsNotNone(scanner.session_manager.session.auth)

        scanner.session_manager.close()

    def test_bearer_token_setup(self):
        """Test bearer token authentication"""
        test_target = os.getenv('TEST_TARGET', 'http://example.com')

        scanner = SecurityScanner(
            test_target,
            auth_type='bearer',
            auth_credentials={'token': 'test_token_123'}
        )

        # Should have Authorization header
        self.assertIn('Authorization', scanner.session_manager.session.headers)
        self.assertIn('Bearer', scanner.session_manager.session.headers['Authorization'])

        scanner.session_manager.close()

    def test_proxy_setup(self):
        """Test proxy configuration"""
        test_target = os.getenv('TEST_TARGET', 'http://example.com')

        scanner = SecurityScanner(
            test_target,
            proxy='http://127.0.0.1:8080'
        )

        # Should have proxy configured
        self.assertIn('http', scanner.session_manager.session.proxies)
        self.assertEqual(scanner.session_manager.session.proxies['http'], 'http://127.0.0.1:8080')

        scanner.session_manager.close()


def run_integration_tests():
    """Run integration tests"""
    if not os.getenv('TEST_TARGET'):
        print("=" * 70)
        print("Integration Tests Skipped")
        print("=" * 70)
        print("\nTo run integration tests:")
        print("1. Set up a test target (e.g., DVWA, WebGoat, or Juice Shop)")
        print("2. Export TEST_TARGET environment variable:")
        print("   export TEST_TARGET=http://localhost")
        print("3. Run tests again")
        print("=" * 70)
        return True

    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(sys.modules[__name__])

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_integration_tests()
    sys.exit(0 if success else 1)
