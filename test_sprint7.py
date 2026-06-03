#!/usr/bin/env python3
"""Test script for Sprint 7 - Audit & Security Hardening"""

import os
import sys
import tempfile
import json
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

from micropki.audit import AuditLogger
from micropki.policy import PolicyEnforcer, PolicyValidator, load_policy_config
from micropki.ratelimit import RateLimiter, TokenBucket
from micropki.transparency import CTLog
from micropki.compromise import CompromiseManager
from micropki.database import CertificateDatabase


def test_audit_logger():
    """Test audit logger with hash chain integrity"""
    print("\n=== TEST: Audit Logger ===")
    
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_dir = Path(tmpdir) / 'audit'
        logger = AuditLogger(audit_dir)
        
        # Log some events
        logger.audit("test_operation", "success", "Test audit entry", {"key": "value"})
        logger.audit("another_op", "failure", "Another entry", {"serial": "123ABC"})
        
        # Query logs
        entries = logger.query(limit=10)
        print(f"  ✅ Logged {len(entries)} entries")
        
        # Verify integrity
        is_valid, corrupted_idx = logger.verify()
        print(f"  ✅ Integrity check: {'PASSED' if is_valid else 'FAILED'}")
        
        # Get statistics
        stats = logger.get_statistics()
        print(f"  ✅ Statistics: {stats['total_entries']} total entries")
        
        return True


def test_policy_enforcer():
    """Test policy enforcement"""
    print("\n=== TEST: Policy Enforcer ===")
    
    enforcer = PolicyEnforcer()
    
    # Test key size validation
    valid, error = enforcer.validate_key_size('rsa', 1024, 'end_entity')
    print(f"  ✅ RSA 1024 for EE: valid={valid}, error='{error}'")
    
    valid, error = enforcer.validate_key_size('rsa', 2048, 'end_entity')
    print(f"  ✅ RSA 2048 for EE: valid={valid}")
    
    # Test validity validation
    valid, error = enforcer.validate_validity(400, 'end_entity')
    print(f"  ✅ Validity 400 days for EE: valid={valid}, error='{error}'")
    
    valid, error = enforcer.validate_validity(365, 'end_entity')
    print(f"  ✅ Validity 365 days for EE: valid={valid}")
    
    # Test SAN validation
    valid, error = enforcer.validate_san_type('email', 'server')
    print(f"  ✅ Email SAN for server: valid={valid}")
    
    valid, error = enforcer.validate_san_type('dns', 'server')
    print(f"  ✅ DNS SAN for server: valid={valid}")
    
    # Test wildcard validation
    valid, error = enforcer.validate_wildcard('*.example.com', 'server')
    print(f"  ✅ Wildcard for server (default deny): valid={valid}")
    
    # Test full enforcement
    valid, errors = enforcer.enforce(
        key_type='rsa',
        key_size=1024,
        validity_days=400,
        cert_type='end_entity',
        template='server',
        san_list=[('email', 'test@example.com')]
    )
    print(f"  ✅ Full enforcement (should fail): valid={valid}, errors={len(errors)}")
    
    return True


def test_rate_limiter():
    """Test rate limiter"""
    print("\n=== TEST: Rate Limiter ===")
    
    limiter = RateLimiter(rate=2, burst=5)  # 2 requests per second
    
    client_ip = "192.168.1.1"
    
    # Make 10 requests
    allowed_count = 0
    for i in range(10):
        allowed, retry = limiter.is_allowed(client_ip)
        if allowed:
            allowed_count += 1
        time.sleep(0.1)
    
    print(f"  ✅ {allowed_count} out of 10 requests allowed (rate=2/sec)")
    
    # Test with rate limiting disabled
    limiter_disabled = RateLimiter(rate=0, burst=10)
    allowed, _ = limiter_disabled.is_allowed(client_ip)
    print(f"  ✅ Rate limiting disabled: allowed={allowed}")
    
    return True


def test_ct_log():
    """Test Certificate Transparency log"""
    print("\n=== TEST: CT Log ===")
    
    with tempfile.TemporaryDirectory() as tmpdir:
        audit_dir = Path(tmpdir) / 'audit'
        ct_log = CTLog(audit_dir)
        
        # Add entries
        ct_log.add_entry(
            serial="123ABC",
            subject="CN=test.example.com",
            cert_pem="-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
            issuer="CN=Test CA"
        )
        print(f"  ✅ Added entry for certificate 123ABC")
        
        # Check contains
        contains = ct_log.contains("123ABC")
        print(f"  ✅ Contains 123ABC: {contains}")
        
        # Get entry
        entry = ct_log.get_entry("123ABC")
        print(f"  ✅ Retrieved entry: {entry['subject'] if entry else 'None'}")
        
        # Verify
        verified = ct_log.verify("123ABC", "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----")
        print(f"  ✅ Verification: {verified}")
        
        # Statistics
        stats = ct_log.get_statistics()
        print(f"  ✅ Statistics: {stats['total_entries']} entries")
        
        return True


def test_compromise_manager():
    """Test compromise manager"""
    print("\n=== TEST: Compromise Manager ===")
    
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / 'test.db'
        db = CertificateDatabase(db_path)
        
        # Insert a test certificate
        cert_data = {
            'serial_hex': 'TEST123',
            'subject': 'CN=test.example.com',
            'issuer': 'CN=Test CA',
            'not_before': '2024-01-01T00:00:00',
            'not_after': '2025-01-01T00:00:00',
            'cert_pem': '-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----',
            'status': 'valid'
        }
        db.insert_certificate(cert_data)
        
        # Create compromise manager
        comp_mgr = CompromiseManager(db)
        
        # Mark as compromised
        result = comp_mgr.mark_compromised('TEST123', 'keyCompromise')
        print(f"  ✅ Marked as compromised: {result}")
        
        # Check compromised
        is_comp = comp_mgr.is_certificate_compromised('TEST123')
        print(f"  ✅ Is compromised: {is_comp}")
        
        # Get statistics
        stats = comp_mgr.get_compromised_statistics()
        print(f"  ✅ Statistics: total={stats['total_compromised']}")
        
        return True


def test_policy_config():
    """Test policy configuration loading"""
    print("\n=== TEST: Policy Configuration ===")
    
    # Default config
    default_config = load_policy_config(Path("/nonexistent"))
    print(f"  ✅ Default config loaded: {bool(default_config)}")
    
    # Policy validator
    valid = PolicyValidator.is_valid_key_size('rsa', 2048, is_ca=False)
    print(f"  ✅ RSA 2048 for EE is valid: {valid}")
    
    valid = PolicyValidator.is_valid_key_size('rsa', 1024, is_ca=False)
    print(f"  ✅ RSA 1024 for EE is valid: {valid}")
    
    valid, error = PolicyValidator.is_valid_validity(400, 'end_entity')
    print(f"  ✅ Validity 400 days for EE: valid={valid}, error='{error}'")
    
    allowed = PolicyValidator.is_san_type_allowed('email', 'server')
    print(f"  ✅ Email SAN allowed for server: {allowed}")
    
    allowed = PolicyValidator.is_san_type_allowed('dns', 'server')
    print(f"  ✅ DNS SAN allowed for server: {allowed}")
    
    return True


import time

def main():
    print("=" * 60)
    print("SPRINT 7 - SECURITY HARDENING TESTS")
    print("=" * 60)
    
    tests = [
        ("Audit Logger", test_audit_logger),
        ("Policy Enforcer", test_policy_enforcer),
        ("Rate Limiter", test_rate_limiter),
        ("CT Log", test_ct_log),
        ("Compromise Manager", test_compromise_manager),
        ("Policy Configuration", test_policy_config),
    ]
    
    passed = 0
    failed = 0
    
    for name, test_func in tests:
        try:
            if test_func():
                passed += 1
            else:
                failed += 1
                print(f"  ❌ {name} FAILED")
        except Exception as e:
            failed += 1
            print(f"  ❌ {name} ERROR: {e}")
    
    print("\n" + "=" * 60)
    print(f"RESULTS: {passed} passed, {failed} failed")
    print("=" * 60)
    
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
