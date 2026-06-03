"""Policy enforcement for certificate issuance"""

from typing import Optional, List, Tuple
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


class PolicyValidator:
    """Simplified policy validator for quick checks"""

    @staticmethod
    def is_valid_key_size(key_type: str, key_size: int, is_ca: bool = False) -> bool:
        """Quick check if key size meets minimum requirements"""
        if key_type == 'rsa':
            if is_ca:
                return key_size >= 3072  # Minimum for CA
            else:
                return key_size >= 2048  # Minimum for EE
        elif key_type == 'ecc':
            if is_ca:
                return key_size >= 384
            else:
                return key_size >= 256
        return False

    @staticmethod
    def get_key_size_policy_message(key_type: str, key_size: int, is_ca: bool = False) -> str:
        """Get human-readable policy message for key size"""
        if key_type == 'rsa':
            if is_ca:
                return f"RSA CA key should be at least 3072 bits (recommended 4096), got {key_size}"
            else:
                return f"RSA end-entity key should be at least 2048 bits, got {key_size}"
        elif key_type == 'ecc':
            if is_ca:
                return f"ECC CA key should be P-384 (384 bits), got {key_size}"
            else:
                return f"ECC end-entity key should be at least P-256 (256 bits), got {key_size}"
        return f"Unknown key type: {key_type}"

    @staticmethod
    def is_valid_validity(days: int, cert_type: str) -> Tuple[bool, str]:
        """Quick check if validity period is within limits"""
        limits = {
            'root': 3650,
            'intermediate': 1825,
            'end_entity': 365
        }

        max_days = limits.get(cert_type, 365)

        if days <= 0:
            return False, f"Validity period must be positive, got {days}"

        if days > max_days:
            return False, f"Validity period {days} days exceeds maximum {max_days} days for {cert_type}"

        return True, ""

    @staticmethod
    def is_san_type_allowed(san_type: str, template: str) -> bool:
        """Check if SAN type is allowed for template"""
        allowed = {
            'server': ['dns', 'ip'],
            'client': ['dns', 'email', 'uri'],
            'code_signing': ['dns', 'uri']
        }.get(template, [])

        return san_type in allowed

    @staticmethod
    def has_wildcard(san_value: str) -> bool:
        """Check if SAN value contains wildcard"""
        return '*' in san_value

    @staticmethod
    def get_allowed_san_types(template: str) -> List[str]:
        """Get allowed SAN types for a template"""
        return {
            'server': ['dns', 'ip'],
            'client': ['dns', 'email', 'uri'],
            'code_signing': ['dns', 'uri']
        }.get(template, [])


class PolicyEnforcer:
    """Enforces security policies for certificate issuance"""

    # Maximum validity periods (in days)
    MAX_VALIDITY = {
        'root': 3650,      # 10 years
        'intermediate': 1825,  # 5 years
        'end_entity': 365      # 1 year
    }

    # Minimum key sizes
    MIN_KEY_SIZE = {
        'rsa_ca': 4096,
        'rsa_intermediate': 3072,
        'rsa_ee': 2048,
        'ecc_ca': 384,     # P-384
        'ecc_ee': 256       # P-256
    }

    # Allowed SAN types per template
    ALLOWED_SAN_TYPES = {
        'server': ['dns', 'ip'],
        'client': ['dns', 'email', 'uri'],
        'code_signing': ['dns', 'uri']
    }

    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}
        self.wildcard_allowed = self.config.get('allow_wildcards', False)
        self.max_validity_ee = self.config.get('max_validity_ee', 365)
        self.max_validity_intermediate = self.config.get('max_validity_intermediate', 1825)
        self.max_validity_root = self.config.get('max_validity_root', 3650)
        self.enforce_key_usage = self.config.get('enforce_key_usage', True)
        self.enforce_eku = self.config.get('enforce_eku', True)

    def validate_key_size(self, key_type: str, key_size: int, cert_type: str) -> Tuple[bool, str]:
        """
        Validate key size against policy

        Args:
            key_type: 'rsa' or 'ecc'
            key_size: Size in bits
            cert_type: 'root', 'intermediate', or 'end_entity'

        Returns:
            (is_valid, error_message)
        """
        if key_type == 'rsa':
            if cert_type == 'root':
                min_size = self.MIN_KEY_SIZE['rsa_ca']
            elif cert_type == 'intermediate':
                min_size = self.MIN_KEY_SIZE['rsa_intermediate']
            else:
                min_size = self.MIN_KEY_SIZE['rsa_ee']

            if key_size < min_size:
                return False, f"RSA key size {key_size} is too small. Minimum {min_size} bits for {cert_type}"
            elif cert_type == 'root' and key_size < 4096:
                return False, f"Root CA RSA key must be at least 4096 bits, got {key_size}"

        elif key_type == 'ecc':
            if cert_type in ['root', 'intermediate']:
                min_size = self.MIN_KEY_SIZE['ecc_ca']
                # Root/Intermediate must use P-384
                if key_size != 384:
                    return False, f"Root/Intermediate CA ECC key must be P-384 (384 bits), got {key_size}"
            else:
                min_size = self.MIN_KEY_SIZE['ecc_ee']
                if key_size < min_size:
                    return False, f"ECC key size {key_size} is too small. Minimum {min_size} bits for end-entity"

        return True, ""

    def validate_validity(self, days: int, cert_type: str) -> Tuple[bool, str]:
        """
        Validate validity period against policy

        Args:
            days: Validity period in days
            cert_type: 'root', 'intermediate', or 'end_entity'

        Returns:
            (is_valid, error_message)
        """
        if cert_type == 'root':
            max_days = self.max_validity_root
        elif cert_type == 'intermediate':
            max_days = self.max_validity_intermediate
        else:
            max_days = self.max_validity_ee

        if days <= 0:
            return False, f"Validity period must be positive, got {days}"

        if days > max_days:
            return False, f"Validity period {days} days exceeds maximum {max_days} days for {cert_type}"

        return True, ""

    def validate_san_type(self, san_type: str, template: str) -> Tuple[bool, str]:
        """
        Validate SAN type against template policy

        Args:
            san_type: 'dns', 'ip', 'email', 'uri'
            template: 'server', 'client', 'code_signing'

        Returns:
            (is_valid, error_message)
        """
        allowed = self.ALLOWED_SAN_TYPES.get(template, [])

        if san_type not in allowed:
            return False, f"SAN type '{san_type}' not allowed for {template} template. Allowed: {allowed}"

        return True, ""

    def validate_wildcard(self, san_value: str, template: str) -> Tuple[bool, str]:
        """
        Validate wildcard SAN entries

        Args:
            san_value: SAN value (e.g., '*.example.com')
            template: 'server', 'client', 'code_signing'

        Returns:
            (is_valid, error_message)
        """
        if '*' in san_value:
            if template != 'server':
                return False, f"Wildcard SAN not allowed for {template} template"

            if not self.wildcard_allowed:
                return False, f"Wildcard SAN '{san_value}' not allowed by policy. Set allow_wildcards=true to enable"

        return True, ""

    def validate_csr_signature(self, csr) -> Tuple[bool, str]:
        """
        Validate CSR signature algorithm

        Args:
            csr: CertificateSigningRequest object

        Returns:
            (is_valid, error_message)
        """
        if csr is None:
            return True, ""

        # Check signature algorithm
        sig_algo = csr.signature_algorithm_oid._name

        if 'sha1' in sig_algo.lower():
            return False, f"CSR uses weak signature algorithm: {sig_algo}. SHA-1 is forbidden"

        # For RSA keys, must use SHA-256 or stronger
        if 'rsa' in sig_algo.lower():
            if 'sha256' not in sig_algo.lower() and 'sha384' not in sig_algo.lower() and 'sha512' not in sig_algo.lower():
                return False, f"RSA CSR must use SHA-256 or stronger, got {sig_algo}"

        # For ECC keys, check appropriate hash
        if 'ecdsa' in sig_algo.lower():
            if 'sha384' not in sig_algo.lower() and 'sha256' not in sig_algo.lower():
                return False, f"ECC CSR must use SHA-256 or SHA-384, got {sig_algo}"

        return True, ""

    def validate_ca_constraints(self, csr, is_ca_requested: bool) -> Tuple[bool, str]:
        """
        Validate CA constraints in CSR

        Args:
            csr: CertificateSigningRequest object
            is_ca_requested: Whether the CSR requests CA=true

        Returns:
            (is_valid, error_message)
        """
        if is_ca_requested:
            # For end-entity certificates, CA=true is forbidden
            return False, "End-entity certificates cannot have CA=true"

        return True, ""

    def validate_key_usage(self, cert_type: str, key_usage) -> Tuple[bool, str]:
        """
        Validate Key Usage extension

        Args:
            cert_type: 'root', 'intermediate', or 'end_entity'
            key_usage: KeyUsage object from certificate

        Returns:
            (is_valid, error_message)
        """
        if not self.enforce_key_usage:
            return True, ""

        if cert_type in ['root', 'intermediate']:
            # CA certificates must have keyCertSign and cRLSign
            if not key_usage.key_cert_sign:
                return False, "CA certificate missing keyCertSign"
            if not key_usage.crl_sign:
                return False, "CA certificate missing cRLSign"
        else:
            # End-entity certificates should have digitalSignature
            if not key_usage.digital_signature:
                return False, "End-entity certificate missing digitalSignature"

        return True, ""

    def validate_extended_key_usage(self, template: str, eku) -> Tuple[bool, str]:
        """
        Validate Extended Key Usage against template

        Args:
            template: 'server', 'client', 'code_signing'
            eku: ExtendedKeyUsage object from certificate

        Returns:
            (is_valid, error_message)
        """
        if not self.enforce_eku:
            return True, ""

        expected_oids = {
            'server': ['1.3.6.1.5.5.7.3.1'],  # serverAuth
            'client': ['1.3.6.1.5.5.7.3.2'],  # clientAuth
            'code_signing': ['1.3.6.1.5.5.7.3.3']  # codeSigning
        }

        expected = expected_oids.get(template, [])
        if eku is None:
            return False, f"Missing required EKU for {template} template"

        eku_oids = [oid.dotted_string for oid in eku]

        for expected_oid in expected:
            if expected_oid not in eku_oids:
                return False, f"Missing required EKU: {expected_oid} for {template} template"

        return True, ""

    def check_compromised_key(self, csr, compromise_manager) -> Tuple[bool, str]:
        """
        Check if the public key in CSR is compromised

        Args:
            csr: CertificateSigningRequest object
            compromise_manager: CompromiseManager instance

        Returns:
            (is_valid, error_message)
        """
        if compromise_manager and csr:
            if compromise_manager.check_csr(csr):
                return False, "The public key in this CSR has been compromised and is blocked"
        return True, ""

    def enforce(
        self,
        key_type: str,
        key_size: int,
        validity_days: int,
        cert_type: str,
        template: Optional[str] = None,
        san_list: Optional[List[tuple]] = None,
        csr=None,
        is_ca: bool = False,
        key_usage=None,
        eku=None,
        compromise_manager=None
    ) -> Tuple[bool, List[str]]:
        """
        Enforce all policies

        Args:
            key_type: 'rsa' or 'ecc'
            key_size: Size in bits
            validity_days: Validity period in days
            cert_type: 'root', 'intermediate', or 'end_entity'
            template: Template name for end-entity certificates
            san_list: List of (type, value) tuples
            csr: Optional CSR object for additional validation
            is_ca: Whether this is a CA certificate
            key_usage: Optional KeyUsage object
            eku: Optional ExtendedKeyUsage object
            compromise_manager: Optional CompromiseManager for key compromise check

        Returns:
            (is_valid, list_of_errors)
        """
        errors = []

        # Key size validation
        valid, error = self.validate_key_size(key_type, key_size, cert_type)
        if not valid:
            errors.append(error)

        # Validity validation
        valid, error = self.validate_validity(validity_days, cert_type)
        if not valid:
            errors.append(error)

        # Key Usage validation
        if key_usage:
            valid, error = self.validate_key_usage(cert_type, key_usage)
            if not valid:
                errors.append(error)

        # EKU validation for end-entity certificates
        if cert_type == 'end_entity' and template and eku:
            valid, error = self.validate_extended_key_usage(template, eku)
            if not valid:
                errors.append(error)

        # SAN validation for end-entity certificates
        if cert_type == 'end_entity' and template and san_list:
            for san_type, san_value in san_list:
                valid, error = self.validate_san_type(san_type, template)
                if not valid:
                    errors.append(error)

                valid, error = self.validate_wildcard(san_value, template)
                if not valid:
                    errors.append(error)

        # CSR signature validation (POL-6)
        if csr:
            valid, error = self.validate_csr_signature(csr)
            if not valid:
                errors.append(error)

            # Check for CA=true in end-entity CSR
            if not is_ca:
                try:
                    bc = csr.extensions.get_extension_for_class(x509.BasicConstraints)
                    if bc.value.ca:
                        errors.append("CSR requests CA=true but this is forbidden for end-entity certificates")
                except x509.extensions.ExtensionNotFound:
                    pass

        # Compromised key check (CTL-4)
        if csr and compromise_manager:
            valid, error = self.check_compromised_key(csr, compromise_manager)
            if not valid:
                errors.append(error)

        return len(errors) == 0, errors