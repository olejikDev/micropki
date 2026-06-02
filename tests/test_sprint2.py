import pytest
import tempfile
from pathlib import Path
from unittest.mock import Mock
from micropki.ca import RootCA
from micropki.crypto_utils import load_passphrase_from_file


class TestSprint2:

    @pytest.fixture
    def setup_root_ca(self):
        """Создание Root CA для тестов"""
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = Path(tmpdir) / 'pki'
            passphrase_file = Path(tmpdir) / 'root.pass'
            passphrase_file.write_text("root-pass-123")

            ca = RootCA()
            key_path, cert_path = ca.init_ca(
                subject="/CN=Test Root CA",
                key_type="rsa",
                key_size=4096,
                passphrase_file=passphrase_file,
                out_dir=out_dir,
                validity_days=365
            )

            yield {
                'out_dir': out_dir,
                'root_cert': cert_path,
                'root_key': key_path,
                'root_pass': passphrase_file
            }

    def test_issue_intermediate_ca(self, setup_root_ca):
        """Тест создания Intermediate CA"""
        data = setup_root_ca

        with tempfile.NamedTemporaryFile(mode='w') as intermediate_pass:
            intermediate_pass.write("intermediate-pass")
            intermediate_pass.flush()

            # Use real argparse Namespace instead of Mock
            from argparse import Namespace
            args = Namespace()
            args.root_cert = str(data['root_cert'])
            args.root_key = str(data['root_key'])
            args.root_pass_file = str(data['root_pass'])
            args.subject = "CN=Test Intermediate CA,O=MicroPKI"
            args.key_type = "rsa"
            args.key_size = 4096
            args.passphrase_file = intermediate_pass.name
            args.out_dir = str(data['out_dir'])
            args.validity_days = 1825
            args.pathlen = 0
            args.log_file = None

            from micropki.cli import cmd_ca_issue_intermediate
            result = cmd_ca_issue_intermediate(args)
            assert result == 0

            assert (data['out_dir'] / 'private' / 'intermediate.key.pem').exists()
            assert (data['out_dir'] / 'certs' / 'intermediate.cert.pem').exists()
            assert (data['out_dir'] / 'csrs' / 'intermediate.csr.pem').exists()

    def test_issue_server_certificate(self, setup_root_ca):
        """Тест выпуска серверного сертификата"""
        data = setup_root_ca

        # First create Intermediate CA
        with tempfile.NamedTemporaryFile(mode='w') as int_pass:
            int_pass.write("int-pass-456")
            int_pass.flush()

            from argparse import Namespace
            args = Namespace()
            args.root_cert = str(data['root_cert'])
            args.root_key = str(data['root_key'])
            args.root_pass_file = str(data['root_pass'])
            args.subject = "CN=Test Intermediate CA"
            args.key_type = "rsa"
            args.key_size = 4096
            args.passphrase_file = int_pass.name
            args.out_dir = str(data['out_dir'])
            args.validity_days = 1825
            args.pathlen = 0
            args.log_file = None

            from micropki.cli import cmd_ca_issue_intermediate
            result = cmd_ca_issue_intermediate(args)
            assert result == 0

            # Now issue server certificate
            args2 = Namespace()
            args2.ca_cert = str(data['out_dir'] / 'certs' / 'intermediate.cert.pem')
            args2.ca_key = str(data['out_dir'] / 'private' / 'intermediate.key.pem')
            args2.ca_pass_file = int_pass.name
            args2.template = "server"
            args2.subject = "CN=test.example.com"
            args2.san = ["dns:test.example.com", "dns:www.test.example.com"]
            args2.csr = None
            args2.out_dir = str(data['out_dir'] / 'certs')
            args2.validity_days = 365
            args2.log_file = None
            args2.db_path = None  # Add db_path

            from micropki.cli import cmd_ca_issue_cert
            result = cmd_ca_issue_cert(args2)
            assert result == 0

    def test_server_cert_requires_san(self, setup_root_ca):
        """Тест: серверный сертификат требует SAN"""
        from argparse import Namespace

        # Create Intermediate CA first
        data = setup_root_ca
        with tempfile.NamedTemporaryFile(mode='w') as int_pass:
            int_pass.write("int-pass-789")
            int_pass.flush()

            args = Namespace()
            args.root_cert = str(data['root_cert'])
            args.root_key = str(data['root_key'])
            args.root_pass_file = str(data['root_pass'])
            args.subject = "CN=Test Intermediate CA"
            args.key_type = "rsa"
            args.key_size = 4096
            args.passphrase_file = int_pass.name
            args.out_dir = str(data['out_dir'])
            args.validity_days = 1825
            args.pathlen = 0
            args.log_file = None

            from micropki.cli import cmd_ca_issue_intermediate
            result = cmd_ca_issue_intermediate(args)
            assert result == 0

            # Try to issue server certificate without SAN
            args2 = Namespace()
            args2.ca_cert = str(data['out_dir'] / 'certs' / 'intermediate.cert.pem')
            args2.ca_key = str(data['out_dir'] / 'private' / 'intermediate.key.pem')
            args2.ca_pass_file = int_pass.name
            args2.template = "server"
            args2.subject = "CN=test-nosan.com"
            args2.san = None
            args2.csr = None
            args2.out_dir = str(data['out_dir'] / 'certs')
            args2.validity_days = 365
            args2.log_file = None
            args2.db_path = None

            from micropki.cli import cmd_ca_issue_cert

            # Should fail
            result = cmd_ca_issue_cert(args2)
            assert result != 0  # Non-zero exit code indicates error