"""Subject Alternative Name (SAN) parser module"""

import ipaddress
from typing import List, Tuple, Union
from urllib.parse import urlparse

from cryptography import x509


def parse_san_string(san_str: str) -> Tuple[str, Union[str, ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    """
    Парсинг строки SAN формата "type:value"

    Args:
        san_str: Строка вида "dns:example.com" или "ip:192.168.1.1"

    Returns:
        Кортеж (тип, значение)

    Raises:
        ValueError: Если формат неверный или тип неподдерживается
    """
    if ':' not in san_str:
        raise ValueError(f"Invalid SAN format: {san_str}. Expected 'type:value'")

    san_type, san_value = san_str.split(':', 1)
    san_type = san_type.lower()

    if san_type == 'dns':
        return (san_type, san_value)
    elif san_type == 'ip':
        try:
            ip = ipaddress.ip_address(san_value)
            return (san_type, ip)
        except ValueError:
            raise ValueError(f"Invalid IP address: {san_value}")
    elif san_type == 'email':
        if '@' not in san_value:
            raise ValueError(f"Invalid email address: {san_value}")
        return (san_type, san_value)
    elif san_type == 'uri':
        parsed = urlparse(san_value)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError(f"Invalid URI: {san_value}")
        return (san_type, san_value)
    else:
        raise ValueError(f"Unsupported SAN type: {san_type}. Supported: dns, ip, email, uri")


def build_san_extension(
        san_list: List[str],
        template: str
) -> x509.SubjectAlternativeName:
    """
    Создание SAN расширения из списка строк

    Args:
        san_list: Список SAN строк
        template: Тип шаблона ('server', 'client', 'code_signing')

    Returns:
        SubjectAlternativeName объект
    """
    general_names = []

    for san_str in san_list:
        san_type, san_value = parse_san_string(san_str)

        # Валидация для разных шаблонов
        if template == 'server':
            if san_type not in ['dns', 'ip']:
                raise ValueError(f"Server certificates only support DNS and IP SANs, got {san_type}")
        elif template == 'client':
            if san_type not in ['dns', 'email', 'uri']:
                raise ValueError(f"Client certificates support DNS, email, and URI SANs, got {san_type}")
        elif template == 'code_signing':
            if san_type not in ['dns', 'uri']:
                raise ValueError(f"Code signing certificates support DNS and URI SANs, got {san_type}")

        # Создаем GeneralName
        if san_type == 'dns':
            general_names.append(x509.DNSName(san_value))
        elif san_type == 'ip':
            general_names.append(x509.IPAddress(san_value))
        elif san_type == 'email':
            general_names.append(x509.RFC822Name(san_value))
        elif san_type == 'uri':
            general_names.append(x509.UniformResourceIdentifier(san_value))

    return x509.SubjectAlternativeName(general_names)


def validate_san_requirements(san_list: List[str], template: str):
    """
    Проверка требований к SAN для разных шаблонов

    Args:
        san_list: Список SAN
        template: Тип шаблона
    """
    if template == 'server' and not san_list:
        raise ValueError("Server certificates require at least one SAN (DNS or IP)")

    # Для client - предупреждение, но не ошибка
    if template == 'client' and not san_list:
        import warnings
        warnings.warn("Client certificate without SAN may have limited functionality")