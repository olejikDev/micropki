"""
Certificate templates for server, client, and code signing certificates.
Sprint 2 requirement: distinct templates with proper EKU and SAN policies.
"""

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.hazmat.primitives import hashes
import ipaddress


class CertificateTemplate:
    """Base class for certificate templates"""

    def __init__(self, name, key_usage, extended_key_usage, require_san=False, allowed_san_types=None):
        self.name = name
        self.key_usage = key_usage  # dict with boolean flags
        self.extended_key_usage = extended_key_usage  # list of OIDs
        self.require_san = require_san
        self.allowed_san_types = allowed_san_types or []

    def validate_san(self, san_entries):
        """Validate SAN entries against template requirements"""
        if self.require_san and not san_entries:
            raise ValueError(f"Template '{self.name}' requires at least one SAN entry")

        for san in san_entries:
            san_type, san_value = san.split(":", 1)
            if self.allowed_san_types and san_type not in self.allowed_san_types:
                raise ValueError(
                    f"Template '{self.name}' does not allow SAN type '{san_type}'. "
                    f"Allowed: {self.allowed_san_types}"
                )
        return True

    def build_san_extension(self, san_entries):
        """Build SubjectAlternativeName extension from CLI entries"""
        general_names = []

        for san in san_entries:
            san_type, san_value = san.split(":", 1)

            if san_type == "dns":
                general_names.append(x509.DNSName(san_value))
            elif san_type == "ip":
                general_names.append(x509.IPAddress(ipaddress.ip_address(san_value)))
            elif san_type == "email":
                general_names.append(x509.RFC822Name(san_value))
            elif san_type == "uri":
                from urllib.parse import urlparse
                general_names.append(x509.UniformResourceIdentifier(san_value))
            else:
                raise ValueError(f"Unsupported SAN type: {san_type}")

        return x509.SubjectAlternativeName(general_names)

    def apply_extensions(self, builder, san_entries=None):
        """Apply all template-specific extensions to a CertificateBuilder"""
        # Basic Constraints: CA=FALSE, critical
        builder = builder.add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True
        )

        # Key Usage
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=self.key_usage.get("digital_signature", False),
                content_commitment=False,
                key_encipherment=self.key_usage.get("key_encipherment", False),
                data_encipherment=False,
                key_agreement=self.key_usage.get("key_agreement", False),
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True
        )

        # Extended Key Usage
        if self.extended_key_usage:
            builder = builder.add_extension(
                x509.ExtendedKeyUsage(self.extended_key_usage),
                critical=False
            )

        # Subject Alternative Name (if provided)
        if san_entries:
            builder = builder.add_extension(
                self.build_san_extension(san_entries),
                critical=False
            )

        return builder


# Predefined templates per Sprint 2 requirements
TEMPLATES = {
    "server": CertificateTemplate(
        name="server",
        key_usage={"digital_signature": True, "key_encipherment": True},
        extended_key_usage=[ExtendedKeyUsageOID.SERVER_AUTH],
        require_san=True,
        allowed_san_types=["dns", "ip"]
    ),

    "client": CertificateTemplate(
        name="client",
        key_usage={"digital_signature": True, "key_agreement": True},
        extended_key_usage=[ExtendedKeyUsageOID.CLIENT_AUTH],
        require_san=False,
        allowed_san_types=["email", "dns"]
    ),

    "code_signing": CertificateTemplate(
        name="code_signing",
        key_usage={"digital_signature": True},
        extended_key_usage=[ExtendedKeyUsageOID.CODE_SIGNING],
        require_san=False,
        allowed_san_types=["dns", "uri"]  # limited per spec
    ),
}


def get_template(name):
    """Retrieve a template by name"""
    if name not in TEMPLATES:
        raise ValueError(f"Unknown template: {name}. Available: {list(TEMPLATES.keys())}")
    return TEMPLATES[name]