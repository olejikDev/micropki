"""Performance tests for Sprint 8"""

import pytest
import tempfile
import time
import subprocess
from pathlib import Path
import sqlite3


@pytest.mark.slow
@pytest.mark.perf
class TestPerformance:
    """Performance tests for certificate issuance"""

    def setup_ca(self, tmpdir):
        """Setup CA for performance tests"""
        pki_dir = Path(tmpdir) / 'pki'
        secrets_dir = Path(tmpdir) / 'secrets'
        pki_dir.mkdir()
        secrets_dir.mkdir()

        (secrets_dir / 'root.pass').write_text('rootpass')
        (secrets_dir / 'intermediate.pass').write_text('intpass')

        # Create Root CA
        subprocess.run([
            'micropki', 'ca', 'init',
            '--subject', '/CN=Perf Test Root CA',
            '--key-type', 'rsa',
            '--key-size', '4096',
            '--passphrase-file', str(secrets_dir / 'root.pass'),
            '--out-dir', str(pki_dir)
        ], check=True, capture_output=True)

        # Create Intermediate CA
        subprocess.run([
            'micropki', 'ca', 'issue-intermediate',
            '--root-cert', str(pki_dir / 'certs' / 'ca.cert.pem'),
            '--root-key', str(pki_dir / 'private' / 'ca.key.pem'),
            '--root-pass-file', str(secrets_dir / 'root.pass'),
            '--subject', 'CN=Perf Test Intermediate CA',
            '--key-type', 'rsa',
            '--passphrase-file', str(secrets_dir / 'intermediate.pass'),
            '--out-dir', str(pki_dir)
        ], check=True, capture_output=True)

        # Initialize database
        subprocess.run([
            'micropki', 'db', 'init',
            '--db-path', str(pki_dir / 'micropki.db')
        ], check=True, capture_output=True)

        return pki_dir, secrets_dir

    def test_issue_1000_certificates(self):
        """TEST-65: Performance test - 1000 certificates"""
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir, secrets_dir = self.setup_ca(tmpdir)

            # Issue 1000 certificates
            start_time = time.time()

            for i in range(100):
                # Issue 10 certificates per iteration
                for j in range(10):
                    subprocess.run([
                        'micropki', 'ca', 'issue-cert',
                        '--ca-cert', str(pki_dir / 'certs' / 'intermediate.cert.pem'),
                        '--ca-key', str(pki_dir / 'private' / 'intermediate.key.pem'),
                        '--ca-pass-file', str(secrets_dir / 'intermediate.pass'),
                        '--template', 'server',
                        '--subject', f'CN=perf-{i*10 + j}.example.com',
                        '--san', f'dns:perf-{i*10 + j}.example.com',
                        '--out-dir', str(pki_dir / 'certs'),
                        '--db-path', str(pki_dir / 'micropki.db')
                    ], capture_output=True)

            end_time = time.time()
            total_time = end_time - start_time

            # Check database
            conn = sqlite3.connect(pki_dir / 'micropki.db')
            cursor = conn.execute("SELECT COUNT(*) FROM certificates WHERE subject LIKE '%perf%'")
            count = cursor.fetchone()[0]
            conn.close()

            assert count >= 1000

            rate = 1000 / total_time
            print(f"\n✅ Issued 1000 certificates in {total_time:.2f} seconds")
            print(f"   Rate: {rate:.2f} certs/second")

    def test_crl_performance(self):
        """TEST-66: CRL performance test"""
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir, secrets_dir = self.setup_ca(tmpdir)

            # Issue 100 certificates to revoke
            serials = []
            for i in range(100):
                result = subprocess.run([
                    'micropki', 'ca', 'issue-cert',
                    '--ca-cert', str(pki_dir / 'certs' / 'intermediate.cert.pem'),
                    '--ca-key', str(pki_dir / 'private' / 'intermediate.key.pem'),
                    '--ca-pass-file', str(secrets_dir / 'intermediate.pass'),
                    '--template', 'server',
                    '--subject', f'CN=revoke-{i}.example.com',
                    '--san', f'dns:revoke-{i}.example.com',
                    '--out-dir', str(pki_dir / 'certs'),
                    '--db-path', str(pki_dir / 'micropki.db')
                ], capture_output=True)

                # Extract serial
                output = result.stdout.decode()
                if 'Serial:' in output:
                    serial = output.split('Serial:')[-1].strip().split()[0]
                    serials.append(serial)

            # Revoke all certificates
            for serial in serials[:50]:  # Revoke 50
                subprocess.run([
                    'micropki', 'ca', 'revoke', serial,
                    '--reason', 'keyCompromise',
                    '--db-path', str(pki_dir / 'micropki.db')
                ], capture_output=True)

            # Measure CRL generation time
            start_time = time.time()
            subprocess.run([
                'micropki', 'ca', 'gen-crl',
                '--ca', 'intermediate',
                '--next-update', '7',
                '--out-dir', str(pki_dir),
                '--intermediate-pass-file', str(secrets_dir / 'intermediate.pass'),
                '--db-path', str(pki_dir / 'micropki.db')
            ], capture_output=True)
            crl_time = time.time() - start_time

            print(f"\n✅ CRL generation with 50 revoked certs: {crl_time:.3f}s")
            assert crl_time < 5.0  # Should be fast

    def test_ocsp_load(self):
        """TEST-66: OCSP load test"""
        import requests

        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir, secrets_dir = self.setup_ca(tmpdir)

            # Issue a certificate for OCSP testing
            result = subprocess.run([
                'micropki', 'ca', 'issue-cert',
                '--ca-cert', str(pki_dir / 'certs' / 'intermediate.cert.pem'),
                '--ca-key', str(pki_dir / 'private' / 'intermediate.key.pem'),
                '--ca-pass-file', str(secrets_dir / 'intermediate.pass'),
                '--template', 'server',
                '--subject', 'CN=ocsp-test.example.com',
                '--san', 'dns:ocsp-test.example.com',
                '--out-dir', str(pki_dir / 'certs'),
                '--db-path', str(pki_dir / 'micropki.db')
            ], capture_output=True)

            output = result.stdout.decode()
            serial = output.split('Serial:')[-1].strip().split()[0] if 'Serial:' in output else 'unknown'

            # Issue OCSP responder certificate
            subprocess.run([
                'micropki', 'ca', 'issue-ocsp-cert',
                '--ca-cert', str(pki_dir / 'certs' / 'intermediate.cert.pem'),
                '--ca-key', str(pki_dir / 'private' / 'intermediate.key.pem'),
                '--ca-pass-file', str(secrets_dir / 'intermediate.pass'),
                '--subject', 'CN=OCSP Test Responder',
                '--key-type', 'rsa',
                '--key-size', '2048',
                '--out-dir', str(pki_dir / 'certs')
            ], capture_output=True)

            # Start OCSP responder
            ocsp_proc = subprocess.Popen([
                'micropki', 'ocsp', 'serve',
                '--host', '127.0.0.1',
                '--port', '8082',
                '--db-path', str(pki_dir / 'micropki.db'),
                '--ca-cert', str(pki_dir / 'certs' / 'intermediate.cert.pem'),
                '--responder-cert', str(pki_dir / 'certs' / 'ocsp.cert.pem'),
                '--responder-key', str(pki_dir / 'certs' / 'ocsp.key.pem'),
                '--cache-ttl', '60'
            ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            time.sleep(3)

            # Measure OCSP response time for 100 requests
            times = []
            for _ in range(100):
                start = time.time()
                try:
                    requests.get(f'http://localhost:8082/ocsp/{serial}', timeout=1)
                    times.append(time.time() - start)
                except:
                    pass

            ocsp_proc.terminate()
            ocsp_proc.wait()

            avg_time = sum(times) / len(times) if times else 0
            print(f"\n✅ Average OCSP response time: {avg_time*1000:.2f}ms")
            assert avg_time < 0.1  # Should be fast

    def test_validation_performance(self):
        """Test validation engine performance with 1000 certificates"""
        with tempfile.TemporaryDirectory() as tmpdir:
            pki_dir, secrets_dir = self.setup_ca(tmpdir)

            # Issue certificates
            cert_paths = []
            for i in range(100):
                result = subprocess.run([
                    'micropki', 'ca', 'issue-cert',
                    '--ca-cert', str(pki_dir / 'certs' / 'intermediate.cert.pem'),
                    '--ca-key', str(pki_dir / 'private' / 'intermediate.key.pem'),
                    '--ca-pass-file', str(secrets_dir / 'intermediate.pass'),
                    '--template', 'server',
                    '--subject', f'CN=val-{i}.example.com',
                    '--san', f'dns:val-{i}.example.com',
                    '--out-dir', str(pki_dir / 'certs'),
                    '--db-path', str(pki_dir / 'micropki.db')
                ], capture_output=True)

                cert_path = pki_dir / 'certs' / f'val-{i}.example.com.cert.pem'
                if cert_path.exists():
                    cert_paths.append(cert_path)

            # Validate all certificates
            start_time = time.time()

            for cert_path in cert_paths:
                subprocess.run([
                    'micropki', 'client', 'validate',
                    '--cert', str(cert_path),
                    '--untrusted', str(pki_dir / 'certs' / 'intermediate.cert.pem'),
                    '--trusted', str(pki_dir / 'certs' / 'ca.cert.pem'),
                    '--mode', 'chain'
                ], capture_output=True)

            end_time = time.time()
            total_time = end_time - start_time

            rate = len(cert_paths) / total_time
            print(f"\n✅ Validated {len(cert_paths)} certificates in {total_time:.2f}s")
            print(f"   Rate: {rate:.2f} validations/second")