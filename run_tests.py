#!/usr/bin/env python3
"""
Test runner for Security Scanner v2.0
Runs unit tests and integration tests (if configured)
"""

import sys
import os
from pathlib import Path

# Add tests directory to path
sys.path.insert(0, str(Path(__file__).parent))

def main():
    print("=" * 70)
    print("Security Scanner v2.0 - Test Suite")
    print("=" * 70)
    print()

    # Import test modules
    try:
        from tests import test_scanner, test_integration
    except ImportError as e:
        print(f"Error importing tests: {e}")
        return 1

    # Run unit tests
    print("Running Unit Tests...")
    print("-" * 70)
    unit_success = test_scanner.run_tests()
    print()

    # Run integration tests
    print("Running Integration Tests...")
    print("-" * 70)
    integration_success = test_integration.run_integration_tests()
    print()

    # Summary
    print("=" * 70)
    print("Test Summary")
    print("=" * 70)
    print(f"Unit Tests:        {'✓ PASSED' if unit_success else '✗ FAILED'}")
    print(f"Integration Tests: {'✓ PASSED' if integration_success else '✗ FAILED'}")
    print("=" * 70)
    print()

    if unit_success and integration_success:
        print("✓ All tests passed!")
        return 0
    else:
        print("✗ Some tests failed")
        return 1


if __name__ == '__main__':
    sys.exit(main())
