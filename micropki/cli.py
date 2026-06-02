#!/usr/bin/env python3
"""
MicroPKI - Minimal Public Key Infrastructure Tool
Command Line Interface for Root CA, Intermediate CA, and Certificate Management
"""

import sys
import argparse
import os
from pathlib import Path
from datetime import datetime
import traceback

from .ca import RootCA
from .logger import setup_logger
from .csr import generate_csr, save_csr, load_private_key_for_signing, load_csr
from .certificates import (
    sign_csr, load_certificate, save_certificate,
    parse_distinguished_name, generate_serial_number
)
from .crypto_utils import (
    generate_rsa_key, generate_ecc_key,
    load_passphrase_from_file, save_encrypted_key,
    encrypt_private_key
)
from .san_parser import parse_san_string, validate_san_requirements, build_san_extension
from .templates import get_template
from .database import CertificateDatabase
from .serial import SerialNumberGenerator, get_serial_generator
from .repository import run_repository_server

from cryptography import x509
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID


def validate_args(args):
    """Валидация аргументов для ca init"""
    if not args.subject or not args.subject.strip():
        raise ValueError("Subject cannot be empty")

    if args.key_type not in ['rsa', 'ecc']:
        raise ValueError(f"Invalid key type: {args.key_type}. Must be 'rsa' or 'ecc'")

    if args.key_type == 'rsa' and args.key_size != 4096:
        raise ValueError(f"RSA key size must be 4096 bits, got {args.key_size}")
    if args.key_type == 'ecc' and args.key_size != 384:
        raise ValueError(f"ECC key size must be 384 bits (P-384), got {args.key_size}")

    passphrase_path = Path(args.passphrase_file)
    if not passphrase_path.exists():
        raise FileNotFoundError(f"Passphrase file not found: {args.passphrase_file}")
    if not passphrase_path.is_file():
        raise ValueError(f"Passphrase path is not a file: {args.passphrase_file}")

    out_dir = Path(args.out_dir)
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except PermissionError:
        raise PermissionError(f"Cannot create or write to output directory: {out_dir}")

    if args.validity_days <= 0:
        raise ValueError(f"Validity days must be positive, got {args.validity_days}")

    return True


def cmd_ca_init(args):
    """Команда: micropki ca init - Инициализация Root CA"""
    logger = None

    try:
        validate_args(args)
        logger = setup_logger(args.log_file)
        logger.info("=" * 60)
        logger.info("MicroPKI - Root CA Initialization Started")
        logger.info("=" * 60)

        logger.info(f"Subject: {args.subject}")
        logger.info(f"Key Type: {args.key_type.upper()}")
        logger.info(f"Key Size: {args.key_size}")
        logger.info(f"Output Directory: {args.out_dir}")
        logger.info(f"Validity Days: {args.validity_days}")

        ca = RootCA(logger=logger)
        key_path, cert_path = ca.init_ca(
            subject=args.subject,
            key_type=args.key_type,
            key_size=args.key_size,
            passphrase_file=Path(args.passphrase_file),
            out_dir=Path(args.out_dir),
            validity_days=args.validity_days
        )

        logger.info("=" * 60)
        logger.info("Root CA Initialization Completed Successfully")
        logger.info(f"Private Key: {key_path}")
        logger.info(f"Certificate: {cert_path}")
        logger.info(f"Policy File: {args.out_dir}/policy.txt")
        logger.info("=" * 60)

        print("\n✅ Root CA successfully initialized!")
        print(f"   Private key: {key_path}")
        print(f"   Certificate: {cert_path}")
        print(f"   Policy file: {args.out_dir}/policy.txt")
        print("\n🔒 The private key is encrypted and stored securely.")
        print("📝 All operations have been logged.\n")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Initialization failed: {str(e)}")
            logger.error(traceback.format_exc())
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_ca_issue_intermediate(args):
    """Команда: micropki ca issue-intermediate"""
    logger = None

    try:
        logger = setup_logger(args.log_file)
        logger.info("=" * 60)
        logger.info("Intermediate CA Issuance Started")
        logger.info("=" * 60)

        logger.info(f"Root CA Certificate: {args.root_cert}")
        logger.info(f"Subject: {args.subject}")
        logger.info(f"Key Type: {args.key_type.upper()}")
        logger.info(f"Validity Days: {args.validity_days}")
        logger.info(f"Path Length: {args.pathlen}")

        root_cert = load_certificate(Path(args.root_cert))
        root_passphrase = load_passphrase_from_file(Path(args.root_pass_file))
        root_key = load_private_key_for_signing(Path(args.root_key), root_passphrase)

        out_dir = Path(args.out_dir)
        private_dir = out_dir / 'private'
        private_dir.mkdir(parents=True, exist_ok=True)

        logger.info(f"Generating {args.key_type.upper()} key pair for Intermediate CA")

        if args.key_type == 'rsa':
            intermediate_key = generate_rsa_key(4096)
        else:
            intermediate_key = generate_ecc_key(384)

        intermediate_passphrase = load_passphrase_from_file(Path(args.passphrase_file))
        encrypted_key = encrypt_private_key(intermediate_key, intermediate_passphrase, args.key_type)
        key_path = private_dir / 'intermediate.key.pem'
        save_encrypted_key(encrypted_key, key_path)

        logger.info(f"Intermediate CA private key saved to {key_path}")

        logger.info("Generating CSR for Intermediate CA")
        csr = generate_csr(
            subject_dn=args.subject,
            private_key=intermediate_key,
            key_type=args.key_type,
            ca=True,
            path_length=args.pathlen
        )

        csr_dir = out_dir / 'csrs'
        csr_dir.mkdir(parents=True, exist_ok=True)
        csr_path = csr_dir / 'intermediate.csr.pem'
        save_csr(csr, csr_path)
        logger.info(f"CSR saved to {csr_path}")

        logger.info("Signing Intermediate CA certificate with Root CA")
        intermediate_cert = sign_csr(
            csr=csr,
            ca_cert=root_cert,
            ca_private_key=root_key,
            validity_days=args.validity_days,
            key_type=args.key_type,
            is_ca=True,
            path_length=args.pathlen
        )

        certs_dir = out_dir / 'certs'
        certs_dir.mkdir(parents=True, exist_ok=True)
        cert_path = certs_dir / 'intermediate.cert.pem'
        save_certificate(intermediate_cert, cert_path)

        logger.info(f"Intermediate CA certificate saved to {cert_path}")

        update_policy_with_intermediate(out_dir, args.subject, intermediate_cert, args.key_type, args.pathlen, logger)

        logger.info("=" * 60)
        logger.info("Intermediate CA Issuance Completed Successfully")
        logger.info("=" * 60)

        print(f"\n✅ Intermediate CA successfully created!")
        print(f"   Private key: {key_path}")
        print(f"   Certificate: {cert_path}")
        print(f"   CSR: {csr_path}")
        print("\n🔒 The Intermediate CA private key is encrypted and stored securely.")
        print("📝 All operations have been logged.\n")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to create Intermediate CA: {str(e)}")
            logger.error(traceback.format_exc())
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_ca_issue_cert(args):
    """Команда: micropki ca issue-cert"""
    logger = None

    try:
        logger = setup_logger(args.log_file)
        logger.info("=" * 60)
        logger.info(f"Certificate Issuance Started (Template: {args.template})")
        logger.info("=" * 60)

        logger.info(f"CA Certificate: {args.ca_cert}")
        logger.info(f"Subject: {args.subject}")
        logger.info(f"Template: {args.template}")
        if args.san:
            logger.info(f"SANs: {', '.join(args.san)}")
        logger.info(f"Validity Days: {args.validity_days}")

        ca_cert = load_certificate(Path(args.ca_cert))
        ca_passphrase = load_passphrase_from_file(Path(args.ca_pass_file))
        ca_key = load_private_key_for_signing(Path(args.ca_key), ca_passphrase)

        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        subject_dn = parse_distinguished_name(args.subject)
        common_name = None
        for attr in subject_dn:
            if attr.oid._name == 'commonName':
                common_name = attr.value
                break

        if not common_name:
            common_name = "cert"

        safe_name = common_name.replace(' ', '_').replace('*', 'wildcard')

        # Инициализируем базу данных если путь указан
        db = None
        if hasattr(args, 'db_path') and args.db_path:
            db_path = Path(args.db_path)
            if db_path.exists():
                db = CertificateDatabase(db_path)
                logger.info(f"Database connection established: {db_path}")

        if args.csr:
            logger.info(f"Loading CSR from {args.csr}")
            csr = load_csr(Path(args.csr))
            cert_name = safe_name
            private_key = None
        else:
            logger.info(f"Generating key pair for certificate (RSA-2048)")
            private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
                backend=default_backend()
            )

            key_path = out_dir / f"{safe_name}.key.pem"
            key_pem = private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            )
            key_path.write_bytes(key_pem)
            try:
                os.chmod(key_path, 0o600)
            except OSError:
                pass

            logger.warning(f"Private key saved unencrypted to {key_path}")
            print(f"\n⚠️  Warning: Private key stored unencrypted at {key_path}")

            csr = generate_csr(
                subject_dn=args.subject,
                private_key=private_key,
                key_type='rsa',
                ca=False
            )
            cert_name = safe_name

        san_list = []
        if args.san:
            for san in args.san:
                san_list.append(san)

        validate_san_requirements(san_list, args.template)

        san_extension = None
        if san_list:
            san_extension = build_san_extension(san_list, args.template)

        logger.info(f"Signing certificate with {args.template} template")

        ca_key_type = 'rsa' if hasattr(ca_key, 'key_size') else 'ecc'

        # Создаем генератор серийных номеров с БД
        serial_gen = None
        if db:
            serial_gen = SerialNumberGenerator(db)

        certificate = sign_csr(
            csr=csr,
            ca_cert=ca_cert,
            ca_private_key=ca_key,
            validity_days=args.validity_days,
            key_type=ca_key_type,
            is_ca=False,
            template=args.template,
            san_list=san_list if san_list else None,
            db=db,
            serial_generator=serial_gen
        )

        cert_path = out_dir / f"{cert_name}.cert.pem"
        save_certificate(certificate, cert_path)

        logger.info(f"Certificate saved to {cert_path}")
        logger.info(f"Serial Number: {format(certificate.serial_number, 'x').upper()}")
        logger.info(f"Subject: {args.subject}")
        logger.info(f"SANs: {san_list if san_list else 'None'}")

        logger.info("=" * 60)
        logger.info("Certificate Issuance Completed Successfully")
        logger.info("=" * 60)

        print(f"\n✅ Certificate successfully issued!")
        print(f"   Certificate: {cert_path}")
        if not args.csr and private_key:
            print(f"   Private key: {key_path} (⚠️  UNENCRYPTED)")
        print(f"   Serial: {format(certificate.serial_number, 'x').upper()}")
        print("\n📝 Remember to protect the private key file!\n")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to issue certificate: {str(e)}")
            logger.error(traceback.format_exc())
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def update_policy_with_intermediate(out_dir: Path, subject: str, cert: x509.Certificate, key_type: str, pathlen: int,
                                    logger):
    """Обновление policy.txt с информацией о Intermediate CA"""
    policy_path = out_dir / 'policy.txt'

    if policy_path.exists():
        existing = policy_path.read_text(encoding='utf-8')
    else:
        existing = ""

    key_alg = f"{key_type.upper()}-4096" if key_type == 'rsa' else 'ECC-P384'

    intermediate_section = f"""

{'=' * 60}
INTERMEDIATE CA INFORMATION
{'=' * 60}

Intermediate CA Subject: {subject}
Serial Number (hex): {format(cert.serial_number, 'x').upper()}
Validity Period:
  Not Before: {cert.not_valid_before_utc.isoformat()}
  Not After:  {cert.not_valid_after_utc.isoformat()}
Key Algorithm: {key_alg}
Path Length Constraint: {pathlen}
Issuer: {cert.issuer.rfc4514_string()}

This Intermediate CA is authorized to issue end-entity certificates
according to the policies defined by the Root CA.
{'=' * 60}
"""

    policy_path.write_text(existing + intermediate_section, encoding='utf-8')

    if logger:
        logger.info(f"Policy document updated with Intermediate CA info: {policy_path}")


def cmd_db_init(args):
    """Команда: micropki db init"""
    logger = setup_logger(args.log_file)

    try:
        db_path = Path(args.db_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)

        logger.info(f"Initializing database at {db_path}")

        db = CertificateDatabase(db_path)

        with db._get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS serial_counter (
                    id INTEGER PRIMARY KEY,
                    counter INTEGER NOT NULL
                )
            """)
            conn.commit()

        logger.info("Database initialized successfully")

        print(f"\n✅ Database initialized: {db_path}")
        print("   Schema created and ready for use.\n")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Database initialization failed: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_ca_list_certs(args):
    """Команда: micropki ca list-certs"""
    logger = setup_logger(args.log_file)

    try:
        db_path = Path(args.db_path)
        if not db_path.exists():
            print(f"❌ Database not found: {db_path}", file=sys.stderr)
            print("   Run 'micropki db init' first.", file=sys.stderr)
            return 1

        db = CertificateDatabase(db_path)

        updated = db.update_expired_status()
        if updated:
            logger.info(f"Updated {updated} expired certificates")

        certs = db.list_certificates(
            status=args.status if args.status != 'all' else None,
            limit=args.limit
        )

        if args.format == 'json':
            import json
            output = []
            for c in certs:
                output.append({
                    'serial': c['serial_hex'],
                    'subject': c['subject'],
                    'issuer': c['issuer'],
                    'not_before': c['not_before'],
                    'not_after': c['not_after'],
                    'status': c['status']
                })
            print(json.dumps(output, indent=2))

        elif args.format == 'csv':
            import csv
            writer = csv.writer(sys.stdout)
            writer.writerow(['Serial', 'Subject', 'Issuer', 'Not Before', 'Not After', 'Status'])
            for c in certs:
                writer.writerow([
                    c['serial_hex'],
                    c['subject'],
                    c['issuer'],
                    c['not_before'],
                    c['not_after'],
                    c['status']
                ])

        else:  # table format
            print("\n" + "=" * 120)
            print(f"{'Serial':<20} {'Subject':<40} {'Status':<10} {'Expires':<20}")
            print("=" * 120)
            for c in certs:
                serial_short = c['serial_hex'][:16] + "..." if len(c['serial_hex']) > 16 else c['serial_hex']
                subject_short = c['subject'][:37] + "..." if len(c['subject']) > 37 else c['subject']
                expires = c['not_after'][:10]
                print(f"{serial_short:<20} {subject_short:<40} {c['status']:<10} {expires:<20}")
            print("=" * 120)
            print(f"Total: {len(certs)} certificates\n")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to list certificates: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_ca_show_cert(args):
    """Команда: micropki ca show-cert <serial>"""
    logger = setup_logger(args.log_file)

    try:
        db_path = Path(args.db_path)
        if not db_path.exists():
            print(f"❌ Database not found: {db_path}", file=sys.stderr)
            return 1

        db = CertificateDatabase(db_path)
        serial_hex = args.serial.upper()

        cert = db.get_certificate_by_serial(serial_hex)

        if not cert:
            print(f"❌ Certificate not found: {serial_hex}", file=sys.stderr)
            return 1

        if args.format == 'pem':
            print(cert['cert_pem'])
        else:
            print(f"\nCertificate: {serial_hex}")
            print(f"  Subject: {cert['subject']}")
            print(f"  Issuer: {cert['issuer']}")
            print(f"  Status: {cert['status']}")
            print(f"  Valid From: {cert['not_before']}")
            print(f"  Valid To: {cert['not_after']}")
            if cert['revocation_reason']:
                print(f"  Revoked: {cert['revocation_reason']}")
            print()

        logger.info(f"Retrieved certificate: {serial_hex}")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to show certificate: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_repo_serve(args):
    """Команда: micropki repo serve"""
    logger = setup_logger(args.log_file)

    try:
        db_path = Path(args.db_path)
        cert_dir = Path(args.cert_dir)

        if not db_path.exists():
            print(f"❌ Database not found: {db_path}", file=sys.stderr)
            print("   Run 'micropki db init' first.", file=sys.stderr)
            return 1

        if not cert_dir.exists():
            print(f"❌ Certificate directory not found: {cert_dir}", file=sys.stderr)
            return 1

        run_repository_server(
            host=args.host,
            port=args.port,
            db_path=db_path,
            cert_dir=cert_dir,
            logger=logger,
            debug=args.debug
        )

        return 0

    except KeyboardInterrupt:
        print("\n\n🛑 Server stopped by user")
        return 0
    except Exception as e:
        if logger:
            logger.error(f"Failed to start repository server: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def main():
    """Главная точка входа"""
    parser = argparse.ArgumentParser(
        prog='micropki',
        description='MicroPKI - Minimal Public Key Infrastructure Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  # Initialize RSA-based Root CA
  micropki ca init \\
      --subject "/CN=Demo Root CA" \\
      --key-type rsa \\
      --key-size 4096 \\
      --passphrase-file ./secrets/ca.pass \\
      --out-dir ./pki

  # Initialize ECC-based Root CA (P-384)
  micropki ca init \\
      --subject "CN=ECC Root CA,O=MicroPKI,C=US" \\
      --key-type ecc \\
      --key-size 384 \\
      --passphrase-file ./secrets/ca.pass \\
      --out-dir ./pki

  # Create Intermediate CA
  micropki ca issue-intermediate \\
      --root-cert ./pki/certs/ca.cert.pem \\
      --root-key ./pki/private/ca.key.pem \\
      --root-pass-file ./secrets/root.pass \\
      --subject "CN=MicroPKI Intermediate CA" \\
      --key-type rsa \\
      --passphrase-file ./secrets/intermediate.pass \\
      --out-dir ./pki

  # Issue Server Certificate
  micropki ca issue-cert \\
      --ca-cert ./pki/certs/intermediate.cert.pem \\
      --ca-key ./pki/private/intermediate.key.pem \\
      --ca-pass-file ./secrets/intermediate.pass \\
      --template server \\
      --subject "CN=example.com" \\
      --san dns:example.com \\
      --san dns:www.example.com

  # Database commands
  micropki db init --db-path ./pki/micropki.db
  micropki ca list-certs --status valid
  micropki ca show-cert <serial>
  micropki repo serve --host 0.0.0.0 --port 8080
        """
    )

    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    subparsers.required = True

    # Subcommand: ca
    ca_parser = subparsers.add_parser('ca', help='Certificate Authority operations')
    ca_subparsers = ca_parser.add_subparsers(dest='ca_command', help='CA commands')
    ca_subparsers.required = True

    # ca init
    init_parser = ca_subparsers.add_parser('init', help='Initialize a new Root CA')
    init_parser.add_argument('--subject', required=True, help='Distinguished Name')
    init_parser.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    init_parser.add_argument('--key-size', type=int, default=4096)
    init_parser.add_argument('--passphrase-file', required=True)
    init_parser.add_argument('--out-dir', default='./pki')
    init_parser.add_argument('--validity-days', type=int, default=3650)
    init_parser.add_argument('--log-file')

    # ca issue-intermediate
    intermediate_parser = ca_subparsers.add_parser('issue-intermediate', help='Create an Intermediate CA')
    intermediate_parser.add_argument('--root-cert', required=True)
    intermediate_parser.add_argument('--root-key', required=True)
    intermediate_parser.add_argument('--root-pass-file', required=True)
    intermediate_parser.add_argument('--subject', required=True)
    intermediate_parser.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    intermediate_parser.add_argument('--key-size', type=int, default=4096)
    intermediate_parser.add_argument('--passphrase-file', required=True)
    intermediate_parser.add_argument('--out-dir', default='./pki')
    intermediate_parser.add_argument('--validity-days', type=int, default=1825)
    intermediate_parser.add_argument('--pathlen', type=int, default=0)
    intermediate_parser.add_argument('--log-file')

    # ca issue-cert
    cert_parser = ca_subparsers.add_parser('issue-cert', help='Issue an end-entity certificate')
    cert_parser.add_argument('--ca-cert', required=True)
    cert_parser.add_argument('--ca-key', required=True)
    cert_parser.add_argument('--ca-pass-file', required=True)
    cert_parser.add_argument('--template', required=True, choices=['server', 'client', 'code_signing'])
    cert_parser.add_argument('--subject', required=True)
    cert_parser.add_argument('--san', action='append')
    cert_parser.add_argument('--csr')
    cert_parser.add_argument('--out-dir', default='./pki/certs')
    cert_parser.add_argument('--validity-days', type=int, default=365)
    cert_parser.add_argument('--db-path', default='./pki/micropki.db')
    cert_parser.add_argument('--log-file')

    # ca list-certs
    list_parser = ca_subparsers.add_parser('list-certs', help='List certificates from database')
    list_parser.add_argument('--status', choices=['valid', 'revoked', 'expired', 'all'], default='all')
    list_parser.add_argument('--format', choices=['table', 'json', 'csv'], default='table')
    list_parser.add_argument('--limit', type=int, default=100)
    list_parser.add_argument('--db-path', default='./pki/micropki.db')
    list_parser.add_argument('--log-file')

    # ca show-cert
    show_parser = ca_subparsers.add_parser('show-cert', help='Show certificate by serial')
    show_parser.add_argument('serial', help='Certificate serial number (hex)')
    show_parser.add_argument('--format', choices=['text', 'pem'], default='text')
    show_parser.add_argument('--db-path', default='./pki/micropki.db')
    show_parser.add_argument('--log-file')

    # Subcommand: db
    db_parser = subparsers.add_parser('db', help='Database operations')
    db_subparsers = db_parser.add_subparsers(dest='db_command', help='DB commands')
    db_subparsers.required = True

    db_init_parser = db_subparsers.add_parser('init', help='Initialize certificate database')
    db_init_parser.add_argument('--db-path', default='./pki/micropki.db')
    db_init_parser.add_argument('--log-file')

    # Subcommand: repo
    repo_parser = subparsers.add_parser('repo', help='Repository server operations')
    repo_subparsers = repo_parser.add_subparsers(dest='repo_command', help='Repo commands')
    repo_subparsers.required = True

    repo_serve_parser = repo_subparsers.add_parser('serve', help='Start repository server')
    repo_serve_parser.add_argument('--host', default='127.0.0.1')
    repo_serve_parser.add_argument('--port', type=int, default=8080)
    repo_serve_parser.add_argument('--db-path', default='./pki/micropki.db')
    repo_serve_parser.add_argument('--cert-dir', default='./pki/certs')
    repo_serve_parser.add_argument('--debug', action='store_true')
    repo_serve_parser.add_argument('--log-file')

    args = parser.parse_args()

    if args.command == 'ca':
        if args.ca_command == 'init':
            return cmd_ca_init(args)
        elif args.ca_command == 'issue-intermediate':
            return cmd_ca_issue_intermediate(args)
        elif args.ca_command == 'issue-cert':
            return cmd_ca_issue_cert(args)
        elif args.ca_command == 'list-certs':
            return cmd_ca_list_certs(args)
        elif args.ca_command == 'show-cert':
            return cmd_ca_show_cert(args)
    elif args.command == 'db' and args.db_command == 'init':
        return cmd_db_init(args)
    elif args.command == 'repo' and args.repo_command == 'serve':
        return cmd_repo_serve(args)

    parser.print_help()
    return 1


if __name__ == '__main__':
    sys.exit(main())