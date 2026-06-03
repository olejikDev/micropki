"""Configuration management for MicroPKI"""

import json
import yaml
from pathlib import Path
from typing import Dict, Any, Optional


class Config:
    """Configuration manager for MicroPKI"""

    DEFAULT_CONFIG = {
        'pki': {
            'out_dir': './pki',
            'db_path': './pki/micropki.db',
            'cert_dir': './pki/certs',
            'private_dir': './pki/private',
            'crl_dir': './pki/crl',
            'audit_dir': './pki/audit'
        },
        'policy': {
            'allow_wildcards': False,
            'max_validity_ee': 365,
            'max_validity_intermediate': 1825,
            'max_validity_root': 3650,
            'enforce_key_usage': True,
            'enforce_eku': True,
            'min_rsa_ca': 4096,
            'min_rsa_intermediate': 3072,
            'min_rsa_ee': 2048,
            'min_ecc_ca': 384,
            'min_ecc_ee': 256
        },
        'rate_limiting': {
            'enabled': False,
            'rate': 10,
            'burst': 20
        },
        'audit': {
            'enabled': True,
            'log_file': 'audit.log',
            'chain_file': 'chain.dat'
        },
        'server': {
            'host': '127.0.0.1',
            'port': 8080,
            'debug': False
        },
        'ocsp': {
            'host': '127.0.0.1',
            'port': 8081,
            'cache_ttl': 60
        }
    }

    def __init__(self, config_path: Optional[Path] = None):
        self.config = self.DEFAULT_CONFIG.copy()
        if config_path and config_path.exists():
            self.load(config_path)

    def load(self, config_path: Path):
        """Load configuration from file"""
        try:
            with open(config_path, 'r') as f:
                if config_path.suffix in ['.yaml', '.yml']:
                    loaded = yaml.safe_load(f)
                elif config_path.suffix == '.json':
                    loaded = json.load(f)
                else:
                    raise ValueError(f"Unsupported config format: {config_path.suffix}")

            # Deep merge
            self._merge(self.config, loaded)
        except Exception as e:
            raise ValueError(f"Failed to load config: {e}")

    def _merge(self, base: dict, override: dict):
        """Deep merge two dictionaries"""
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._merge(base[key], value)
            else:
                base[key] = value

    def save(self, config_path: Path):
        """Save configuration to file"""
        config_path.parent.mkdir(parents=True, exist_ok=True)

        if config_path.suffix in ['.yaml', '.yml']:
            with open(config_path, 'w') as f:
                yaml.dump(self.config, f, default_flow_style=False)
        elif config_path.suffix == '.json':
            with open(config_path, 'w') as f:
                json.dump(self.config, f, indent=2)
        else:
            raise ValueError(f"Unsupported config format: {config_path.suffix}")

    def get(self, key: str, default=None):
        """Get configuration value by dot-notation key"""
        keys = key.split('.')
        value = self.config
        for k in keys:
            if isinstance(value, dict):
                value = value.get(k)
            else:
                return default
        return value if value is not None else default

    def set(self, key: str, value: Any):
        """Set configuration value by dot-notation key"""
        keys = key.split('.')
        target = self.config
        for k in keys[:-1]:
            if k not in target:
                target[k] = {}
            target = target[k]
        target[keys[-1]] = value


def load_config(config_path: Optional[Path] = None) -> Config:
    """Load configuration from file or create default"""
    if config_path and config_path.exists():
        return Config(config_path)

    # Try default locations
    default_paths = [
        Path('./micropki.yaml'),
        Path('./micropki.yml'),
        Path('./micropki.json'),
        Path('./config/micropki.yaml'),
        Path('~/.micropki/config.yaml')
    ]

    for path in default_paths:
        expanded = Path(path).expanduser()
        if expanded.exists():
            return Config(expanded)

    return Config()