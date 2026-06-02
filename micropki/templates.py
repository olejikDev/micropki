"""Certificate templates for different use cases"""

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from typing import Dict, Any, Optional


class CertificateTemplate:
    """Базовый класс для шаблонов сертификатов"""

    def __init__(self, name: str):
        self.name = name

    def get_extensions(
        self,
        public_key,
        ca_cert: x509.Certificate,
        san_extension: Optional[x509.SubjectAlternativeName] = None
    ) -> Dict[str, Any]:
        """
        Получение расширений для сертификата

        Returns:
            Словарь с расширениями
        """
        raise NotImplementedError


class ServerTemplate(CertificateTemplate):
    """Шаблон для серверных сертификатов (TLS)"""

    def __init__(self):
        super().__init__("server")

    def get_extensions(self, public_key, ca_cert, san_extension=None):
        extensions = {}

        # Basic Constraints: не CA
        extensions['basic_constraints'] = (x509.BasicConstraints(ca=False, path_length=None), True)

        # Key Usage
        key_usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        )
        extensions['key_usage'] = (key_usage, True)

        # Extended Key Usage: serverAuth
        extensions['extended_key_usage'] = (
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            False
        )

        # Subject Alternative Name
        if san_extension:
            extensions['subject_alt_name'] = (san_extension, False)

        return extensions


class ClientTemplate(CertificateTemplate):
    """Шаблон для клиентских сертификатов (аутентификация)"""

    def __init__(self):
        super().__init__("client")

    def get_extensions(self, public_key, ca_cert, san_extension=None):
        extensions = {}

        # Basic Constraints: не CA
        extensions['basic_constraints'] = (x509.BasicConstraints(ca=False, path_length=None), True)

        # Key Usage
        key_usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=True,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        )
        extensions['key_usage'] = (key_usage, True)

        # Extended Key Usage: clientAuth
        extensions['extended_key_usage'] = (
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            False
        )

        # Subject Alternative Name
        if san_extension:
            extensions['subject_alt_name'] = (san_extension, False)

        return extensions


class CodeSigningTemplate(CertificateTemplate):
    """Шаблон для сертификатов подписи кода"""

    def __init__(self):
        super().__init__("code_signing")

    def get_extensions(self, public_key, ca_cert, san_extension=None):
        extensions = {}

        # Basic Constraints: не CA
        extensions['basic_constraints'] = (x509.BasicConstraints(ca=False, path_length=None), True)

        # Key Usage
        key_usage = x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False
        )
        extensions['key_usage'] = (key_usage, True)

        # Extended Key Usage: codeSigning
        extensions['extended_key_usage'] = (
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]),
            False
        )

        # Subject Alternative Name (опционально)
        if san_extension:
            extensions['subject_alt_name'] = (san_extension, False)

        return extensions


def get_template(template_name: str) -> CertificateTemplate:
    """
    Получение шаблона по имени

    Args:
        template_name: Имя шаблона ('server', 'client', 'code_signing')

    Returns:
        Экземпляр шаблона
    """
    templates = {
        'server': ServerTemplate,
        'client': ClientTemplate,
        'code_signing': CodeSigningTemplate
    }

    if template_name not in templates:
        raise ValueError(f"Unknown template: {template_name}. Available: {list(templates.keys())}")

    return templates[template_name]()