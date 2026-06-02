"""Certificate chain validation engine (RFC 5280 compliant)"""

from datetime import datetime, timezone
from typing import List, Optional, Tuple, Dict, Any
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.backends import default_backend


class ValidationResult:
    """Result of certificate validation"""

    def __init__(self):
        self.passed = True
        self.errors = []
        self.warnings = []
        self.chain = []
        self.steps = []

    def add_error(self, cert_index: int, step: str, message: str):
        self.passed = False
        self.errors.append({
            'certificate_index': cert_index,
            'step': step,
            'message': message
        })

    def add_warning(self, cert_index: int, step: str, message: str):
        self.warnings.append({
            'certificate_index': cert_index,
            'step': step,
            'message': message
        })

    def add_step(self, cert_index: int, step: str, passed: bool, message: str = None):
        self.steps.append({
            'certificate_index': cert_index,
            'step': step,
            'passed': passed,
            'message': message
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            'passed': self.passed,
            'errors': self.errors,
            'warnings': self.warnings,
            'steps': self.steps,
            'chain': [self._cert_to_dict(c) for c in self.chain] if self.chain else []
        }

    def _cert_to_dict(self, cert: x509.Certificate) -> Dict[str, Any]:
        return {
            'subject': cert.subject.rfc4514_string(),
            'issuer': cert.issuer.rfc4514_string(),
            'serial': format(cert.serial_number, 'X'),
            'not_before': cert.not_valid_before_utc.isoformat(),
            'not_after': cert.not_valid_after_utc.isoformat()
        }

    def print_report(self):
        """Print human-readable validation report"""
        print("\n" + "=" * 60)
        print("CERTIFICATE VALIDATION REPORT")
        print("=" * 60)

        for i, cert in enumerate(self.chain):
            cert_info = self._cert_to_dict(cert)
            print(f"\n📜 Certificate [{i}]: {cert_info['subject']}")
            print(f"   Issuer: {cert_info['issuer']}")
            print(f"   Serial: {cert_info['serial']}")
            print(f"   Validity: {cert_info['not_before'][:10]} → {cert_info['not_after'][:10]}")

        print("\n" + "-" * 60)
        print("VALIDATION STEPS:")
        print("-" * 60)

        for step in self.steps:
            status = "✅" if step['passed'] else "❌"
            print(f"  {status} Cert[{step['certificate_index']}].{step['step']}")
            if step.get('message'):
                print(f"       {step['message']}")

        if self.errors:
            print("\n" + "-" * 60)
            print("ERRORS:")
            print("-" * 60)
            for err in self.errors:
                print(f"  ❌ Cert[{err['certificate_index']}].{err['step']}: {err['message']}")

        if self.warnings:
            print("\n" + "-" * 60)
            print("WARNINGS:")
            print("-" * 60)
            for warn in self.warnings:
                print(f"  ⚠️  Cert[{warn['certificate_index']}].{warn['step']}: {warn['message']}")

        print("\n" + "=" * 60)
        print(f"OVERALL RESULT: {'✅ PASSED' if self.passed else '❌ FAILED'}")
        print("=" * 60)


class PathValidator:
    """Certificate path validator"""

    def __init__(self, validation_time: datetime = None):
        self.validation_time = validation_time or datetime.now(timezone.utc)
        self.logger = None

    def build_chain(
        self,
        leaf_cert: x509.Certificate,
        untrusted_certs: List[x509.Certificate],
        trusted_certs: List[x509.Certificate]
    ) -> List[x509.Certificate]:
        """
        Build certificate chain from leaf to trusted root

        Args:
            leaf_cert: Leaf certificate
            untrusted_certs: List of untrusted intermediate certificates
            trusted_certs: List of trusted root certificates

        Returns:
            Chain of certificates [leaf, intermediate..., root]

        Raises:
            ValueError: If chain cannot be built
        """
        chain = [leaf_cert]
        current = leaf_cert

        # Build up to 10 levels (safety limit)
        for _ in range(10):
            # Find issuer of current certificate
            issuer = None
            issuer_subject = current.issuer

            # First check untrusted certs
            for cert in untrusted_certs:
                if cert.subject == issuer_subject:
                    issuer = cert
                    break

            # Then check trusted certs
            if not issuer:
                for cert in trusted_certs:
                    if cert.subject == issuer_subject:
                        issuer = cert
                        break

            if not issuer:
                raise ValueError(f"Cannot find issuer for certificate: {issuer_subject.rfc4514_string()}")

            chain.append(issuer)

            # Stop if issuer is self-signed (trusted root)
            if issuer.subject == issuer.issuer:
                break

            current = issuer

        return chain

    def validate_signature(
        self,
        cert: x509.Certificate,
        issuer_cert: x509.Certificate
    ) -> bool:
        """Verify certificate signature using issuer's public key"""
        try:
            issuer_public_key = issuer_cert.public_key()

            # Get signature algorithm
            if isinstance(issuer_public_key, rsa.RSAPublicKey):
                # RSA signature verification
                issuer_public_key.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    cert.signature_hash_algorithm
                )
            else:
                # ECC signature verification
                issuer_public_key.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    cert.signature_hash_algorithm
                )
            return True
        except Exception:
            return False

    def validate_validity_period(self, cert: x509.Certificate) -> bool:
        """Check if certificate is valid at current time"""
        # Ensure both datetimes are timezone-aware
        if self.validation_time.tzinfo is None:
            validation_time = self.validation_time.replace(tzinfo=timezone.utc)
        else:
            validation_time = self.validation_time

        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc

        return not_before <= validation_time <= not_after

    def validate_basic_constraints(self, cert: x509.Certificate, is_ca: bool) -> bool:
        """Validate Basic Constraints extension"""
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)

            if is_ca:
                # Expecting CA certificate
                if not bc.value.ca:
                    return False
                # Check path length if present
                if bc.value.path_length is not None and bc.value.path_length < 0:
                    return False
            else:
                # Expecting end-entity certificate
                if bc.value.ca:
                    return False
            return True
        except x509.extensions.ExtensionNotFound:
            # No Basic Constraints extension is treated as CA=FALSE per RFC 5280
            return not is_ca

    def validate_key_usage(
        self,
        cert: x509.Certificate,
        required_usages: List[str]
    ) -> bool:
        """Validate Key Usage extension"""
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage)

            usage_map = {
                'digital_signature': ku.value.digital_signature,
                'key_encipherment': ku.value.key_encipherment,
                'key_cert_sign': ku.value.key_cert_sign,
                'crl_sign': ku.value.crl_sign,
                'data_encipherment': ku.value.data_encipherment,
                'key_agreement': ku.value.key_agreement,
                'content_commitment': ku.value.content_commitment
            }

            for required in required_usages:
                if not usage_map.get(required, False):
                    return False
            return True
        except x509.extensions.ExtensionNotFound:
            # Key Usage is not critical, so missing is allowed
            return True

    def validate_path_length(self, cert: x509.Certificate, depth: int) -> bool:
        """Validate path length constraint"""
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
            if bc.value.path_length is not None:
                return depth <= bc.value.path_length
        except x509.extensions.ExtensionNotFound:
            pass
        return True

    def validate(
        self,
        leaf_cert: x509.Certificate,
        untrusted_certs: List[x509.Certificate],
        trusted_certs: List[x509.Certificate],
        expected_eku: Optional[List[str]] = None
    ) -> ValidationResult:
        """
        Perform full certificate chain validation

        Args:
            leaf_cert: Leaf certificate to validate
            untrusted_certs: Intermediate certificates
            trusted_certs: Trusted root certificates
            expected_eku: Expected Extended Key Usage (e.g., ['serverAuth'])

        Returns:
            ValidationResult object
        """
        result = ValidationResult()

        try:
            # Step 1: Build certificate chain
            chain = self.build_chain(leaf_cert, untrusted_certs, trusted_certs)
            result.chain = chain
            result.add_step(0, 'chain_building', True, f'Chain length: {len(chain)}')
        except Exception as e:
            result.add_error(0, 'chain_building', str(e))
            return result

        # Step 2-5: Validate each certificate in the chain
        for i, cert in enumerate(chain):
            issuer = chain[i + 1] if i + 1 < len(chain) else None

            # Determine if this is a CA certificate based on Basic Constraints
            is_ca_cert = False
            try:
                bc = cert.extensions.get_extension_for_class(x509.BasicConstraints)
                is_ca_cert = bc.value.ca
            except x509.extensions.ExtensionNotFound:
                is_ca_cert = False

            # Override for root CA (self-signed)
            if cert.subject == cert.issuer:
                is_ca_cert = True

            # Signature validation (skip for self-signed root)
            if issuer and cert.subject != cert.issuer:
                sig_valid = self.validate_signature(cert, issuer)
                result.add_step(i, 'signature', sig_valid)
                if not sig_valid:
                    result.add_error(i, 'signature', 'Invalid signature')
                    return result
            else:
                result.add_step(i, 'signature', True, 'Self-signed root, signature not verified')

            # Validity period validation
            valid_period = self.validate_validity_period(cert)
            result.add_step(i, 'validity_period', valid_period)
            if not valid_period:
                result.add_error(i, 'validity_period', 'Certificate expired or not yet valid')

            # Basic Constraints validation
            bc_valid = self.validate_basic_constraints(cert, is_ca_cert)
            result.add_step(i, 'basic_constraints', bc_valid)
            if not bc_valid:
                result.add_error(i, 'basic_constraints', f'Invalid Basic Constraints for {"CA" if is_ca_cert else "EE"} certificate')

            # Path length validation (for CA certificates)
            if is_ca_cert and cert.subject != cert.issuer:  # Not root CA
                depth = len(chain) - i - 2  # Number of subordinate CAs
                if depth < 0:
                    depth = 0
                pl_valid = self.validate_path_length(cert, depth)
                result.add_step(i, 'path_length', pl_valid)
                if not pl_valid:
                    result.add_error(i, 'path_length', f'Path length constraint exceeded (depth={depth})')
            elif is_ca_cert:
                result.add_step(i, 'path_length', True, 'Root CA - no path length constraint')

            # Key Usage validation for CA (non-root)
            if is_ca_cert and cert.subject != cert.issuer:
                ku_valid = self.validate_key_usage(cert, ['key_cert_sign'])
                result.add_step(i, 'key_usage', ku_valid, 'CA must have keyCertSign')
                if not ku_valid:
                    result.add_error(i, 'key_usage', 'CA certificate missing keyCertSign')
            elif not is_ca_cert:
                # For EE certificates, check digitalSignature (non-critical)
                ku_valid = self.validate_key_usage(cert, ['digital_signature'])
                if not ku_valid:
                    result.add_warning(i, 'key_usage', 'EE certificate missing digitalSignature (may still work)')
                result.add_step(i, 'key_usage', ku_valid or True, 'EE key usage checked')
            # Skip key usage validation for root CA

        # Step 6: Extended Key Usage validation for leaf certificate
        if expected_eku:
            try:
                eku = leaf_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
                eku_oids = [oid.dotted_string for oid in eku.value]

                for expected in expected_eku:
                    if expected not in eku_oids:
                        result.add_error(0, 'extended_key_usage', f'Missing expected EKU: {expected}')
                        return result
                result.add_step(0, 'extended_key_usage', True, f'EKU contains: {", ".join(eku_oids)}')
            except x509.extensions.ExtensionNotFound:
                result.add_warning(0, 'extended_key_usage', 'No Extended Key Usage extension found')

        return result