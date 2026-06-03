#!/usr/bin/env python3
import sys
import argparse
import os
from pathlib import Path
from datetime import datetime, timezone
import traceback

from .ca import RootCA
from .logger import setup_logger
from .csr import generate_csr, save_csr, load_private_key_for_signing, load_csr
from .certificates import (
    sign_csr, load_certificate, save_certificate,
    parse_distinguished_name, generate_serial_number,
    create_ocsp_certificate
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
from .crl import CRLGenerator
from .ocsp_responder import run_ocsp_server
from .client import request_certificate, validate_certificate, check_revocation_status  # убрали generate_csr
from .audit import AuditLogger
from .compromise import CompromiseManager
from .ratelimit import RateLimiter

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
            intermediate_key = generate_rsa_key(args.key_size)
        else:
            intermediate_key = generate_ecc_key(args.key_size)

        intermediate_passphrase = load_passphrase_from_file(Path(args.passphrase_file))
        encrypted_key = encrypt_private_key(intermediate_key, intermediate_passphrase, args.key_type)
        key_path = private_dir / 'intermediate.key.pem'
        save_encrypted_key(encrypted_key, key_path)

        logger.info(f"Intermediate CA private key saved to {key_path}")

        logger.info("Generating CSR for Intermediate CA")
        # ИСПРАВЛЕНО: используем intermediate_key вместо private_key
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
    logger = setup_logger(args.log_file)

    # Initialize audit before operation
    out_dir = Path(args.out_dir).parent
    audit_dir = out_dir / 'audit'
    audit = None
    if audit_dir.exists():
        from .audit import AuditLogger
        audit = AuditLogger(audit_dir, logger)
        audit.audit(
            operation="issue_certificate",
            status="started",
            message=f"Starting certificate issuance for {args.subject}",
            metadata={
                "subject": args.subject,
                "template": args.template,
                "validity_days": args.validity_days
            }
        )

    try:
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

        # Initialize database if path specified
        db = None
        if hasattr(args, 'db_path') and args.db_path:
            db_path = Path(args.db_path)
            if db_path.exists():
                db = CertificateDatabase(db_path)
                logger.info(f"Database connection established: {db_path}")

        # Parse SAN list
        san_list = []
        if args.san:
            for san in args.san:
                san_list.append(san)

        validate_san_requirements(san_list, args.template)

        # ========== POLICY ENFORCEMENT ==========
        from .policy import PolicyEnforcer

        # Determine key size and type
        key_size = 2048
        key_type = 'rsa'

        if args.csr:
            csr = load_csr(Path(args.csr))
            public_key = csr.public_key()
            if hasattr(public_key, 'key_size'):
                key_size = public_key.key_size
            if isinstance(public_key, rsa.RSAPublicKey):
                key_type = 'rsa'
            else:
                key_type = 'ecc'
        else:
            key_size = 2048
            key_type = 'rsa'

        policy_enforcer = PolicyEnforcer()
        san_tuples = []
        for san in san_list:
            if ':' in san:
                san_type, san_value = san.split(':', 1)
                san_tuples.append((san_type, san_value))

        is_valid, errors = policy_enforcer.enforce(
            key_type=key_type,
            key_size=key_size,
            validity_days=args.validity_days,
            cert_type='end_entity',
            template=args.template,
            san_list=san_tuples if san_tuples else None,
            csr=csr if args.csr else None
        )

        if not is_valid:
            error_msg = "; ".join(errors)
            logger.error(f"Policy violation: {error_msg}")
            print(f"\n❌ Policy violation: {error_msg}", file=sys.stderr)

            if audit:
                audit.audit(
                    operation="issue_certificate",
                    status="failure",
                    message=f"Policy violation: {error_msg}",
                    metadata={
                        "subject": args.subject,
                        "template": args.template,
                        "validity_days": args.validity_days,
                        "errors": errors
                    }
                )
            return 1
        # ========== END POLICY ENFORCEMENT ==========

        # Continue with certificate issuance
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
                ca=False,
                path_length=None
            )
            cert_name = safe_name

        san_extension = None
        if san_list:
            san_extension = build_san_extension(san_list, args.template)

        logger.info(f"Signing certificate with {args.template} template")

        ca_key_type = 'rsa' if hasattr(ca_key, 'key_size') else 'ecc'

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

        # After successful issuance - audit success
        if audit:
            audit.audit(
                operation="issue_certificate",
                status="success",
                message=f"Certificate issued for {args.subject}",
                metadata={
                    "serial": format(certificate.serial_number, 'x').upper(),
                    "subject": args.subject,
                    "template": args.template
                }
            )

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to issue certificate: {str(e)}")
            logger.error(traceback.format_exc())

        # Audit failure
        if audit:
            audit.audit(
                operation="issue_certificate",
                status="failure",
                message=f"Certificate issuance failed: {str(e)}",
                metadata={
                    "subject": args.subject,
                    "template": args.template,
                    "error": str(e)
                }
            )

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

        # Получаем значения rate_limit и rate_burst из args
        rate_limit = getattr(args, 'rate_limit', 0)
        rate_burst = getattr(args, 'rate_burst', 10)

        run_repository_server(
            host=args.host,
            port=args.port,
            db_path=db_path,
            cert_dir=cert_dir,
            logger=logger,
            debug=args.debug,
            rate_limit=rate_limit,
            rate_burst=rate_burst
        )

        return 0

    except KeyboardInterrupt:
        print("\n\n🛑 Server stopped by user")
        return 0
    except Exception as e:
        if logger:
            logger.error(f"Failed to start repository server: {str(e)}")
            logger.error(traceback.format_exc())
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1

def cmd_ca_revoke(args):
    """Команда: micropki ca revoke <serial>"""
    logger = setup_logger(args.log_file)

    try:
        # Initialize database
        db_path = Path(args.db_path)
        if not db_path.exists():
            print(f"❌ Database not found: {db_path}", file=sys.stderr)
            print("   Run 'micropki db init' first.", file=sys.stderr)
            return 1

        db = CertificateDatabase(db_path)

        # Validate reason
        try:
            reason = CRLGenerator.validate_reason(args.reason)
        except ValueError as e:
            print(f"❌ {e}", file=sys.stderr)
            return 1

        # Revoke certificate
        serial_hex = args.serial.upper()

        try:
            revoked = db.revoke_certificate(serial_hex, reason)
        except ValueError as e:
            print(f"❌ {e}", file=sys.stderr)
            return 1

        if revoked:
            print(f"\n✅ Certificate revoked successfully!")
            print(f"   Serial: {serial_hex}")
            print(f"   Reason: {reason}")
            print(f"   Date: {datetime.now(timezone.utc).isoformat()}")
            logger.info(f"Certificate revoked: {serial_hex}, reason: {reason}")
        else:
            print(f"\n⚠️  Certificate already revoked: {serial_hex}")
            logger.warning(f"Attempted to revoke already revoked certificate: {serial_hex}")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to revoke certificate: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_ca_gen_crl(args):
    """Команда: micropki ca gen-crl"""
    logger = setup_logger(args.log_file)

    try:
        # Determine paths
        out_dir = Path(args.out_dir)
        ca_type = args.ca.lower()

        if ca_type == 'root':
            ca_cert_path = out_dir / 'certs' / 'ca.cert.pem'
            ca_key_path = out_dir / 'private' / 'ca.key.pem'
            passphrase_file = Path(args.root_pass_file) if args.root_pass_file else None
        elif ca_type == 'intermediate':
            ca_cert_path = out_dir / 'certs' / 'intermediate.cert.pem'
            ca_key_path = out_dir / 'private' / 'intermediate.key.pem'
            passphrase_file = Path(args.intermediate_pass_file) if args.intermediate_pass_file else None
        else:
            print(f"❌ Invalid CA type: {ca_type}. Use 'root' or 'intermediate'", file=sys.stderr)
            return 1

        # Check files exist
        if not ca_cert_path.exists():
            print(f"❌ CA certificate not found: {ca_cert_path}", file=sys.stderr)
            return 1

        if not ca_key_path.exists():
            print(f"❌ CA private key not found: {ca_key_path}", file=sys.stderr)
            return 1

        if not passphrase_file or not passphrase_file.exists():
            print(f"❌ Passphrase file not found: {passphrase_file}", file=sys.stderr)
            return 1

        # Load passphrase
        ca_passphrase = load_passphrase_from_file(passphrase_file)

        # Initialize database
        db_path = Path(args.db_path)
        if not db_path.exists():
            print(f"❌ Database not found: {db_path}", file=sys.stderr)
            print("   Run 'micropki db init' first.", file=sys.stderr)
            return 1

        db = CertificateDatabase(db_path)

        # Generate CRL
        crl_gen = CRLGenerator(db, out_dir, logger)

        out_file = Path(args.out_file) if args.out_file else None

        crl_path = crl_gen.generate_crl(
            ca_cert_path=ca_cert_path,
            ca_key_path=ca_key_path,
            ca_passphrase=ca_passphrase,
            ca_type=ca_type,
            next_update_days=args.next_update,
            out_file=out_file
        )

        print(f"\n✅ CRL generated successfully!")
        print(f"   CA: {ca_type}")
        print(f"   File: {crl_path}")
        print(f"   Next update: {args.next_update} days")

        # Verify with OpenSSL if available
        print(f"\n📋 To verify with OpenSSL:")
        print(f"   openssl crl -in {crl_path} -inform PEM -text -noout")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to generate CRL: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_ca_check_revoked(args):
    """Команда: micropki ca check-revoked <serial>"""
    logger = setup_logger(args.log_file)

    try:
        db_path = Path(args.db_path)
        if not db_path.exists():
            print(f"❌ Database not found: {db_path}", file=sys.stderr)
            return 1

        db = CertificateDatabase(db_path)

        serial_hex = args.serial.upper()
        status = db.get_certificate_status(serial_hex)

        if status['status'] == 'not_found':
            print(f"❌ Certificate not found: {serial_hex}", file=sys.stderr)
            return 1

        print(f"\nCertificate: {serial_hex}")
        print(f"  Subject: {status['subject']}")
        print(f"  Status: {status['status']}")

        if status['status'] == 'revoked':
            print(f"  Revocation reason: {status['revocation_reason']}")
            print(f"  Revocation date: {status['revocation_date']}")

        logger.info(f"Checked certificate status: {serial_hex} -> {status['status']}")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to check certificate: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_ca_compromise(args):
    """Команда: micropki ca compromise"""
    logger = setup_logger(args.log_file)

    try:
        # Initialize database
        db_path = Path(args.db_path)
        if not db_path.exists():
            print(f"❌ Database not found: {db_path}", file=sys.stderr)
            return 1

        db = CertificateDatabase(db_path)

        # Load certificate
        cert_path = Path(args.cert)
        if not cert_path.exists():
            print(f"❌ Certificate not found: {cert_path}", file=sys.stderr)
            return 1

        from .certificates import load_certificate
        cert = load_certificate(cert_path)
        serial = format(cert.serial_number, 'X').upper()

        # Confirm if not forced
        if not args.force:
            print(f"⚠️  WARNING: You are about to mark certificate {serial} as compromised")
            response = input("   Are you sure? (yes/no): ")
            if response.lower() != 'yes':
                print("Aborted")
                return 0

        # Create compromise manager
        comp_mgr = CompromiseManager(db, logger)

        # Mark as compromised and revoke
        success = comp_mgr.revoke_compromised_certificate(serial, args.reason, db)

        if success:
            # Log to audit
            out_dir = Path(args.out_dir) if args.out_dir else Path('./pki')
            audit_dir = out_dir / 'audit'
            if audit_dir.exists():
                audit = AuditLogger(audit_dir, logger)
                audit.audit(
                    operation="compromise",
                    status="success",
                    message=f"Certificate {serial} marked as compromised",
                    metadata={"serial": serial, "reason": args.reason}
                )

            print(f"\n✅ Certificate {serial} marked as compromised and revoked")
            print(f"   Reason: {args.reason}")

            # Check if certificate was actually revoked
            cert_record = db.get_certificate_by_serial(serial)
            if cert_record and cert_record['status'] == 'revoked':
                print(f"   Status: revoked")
        else:
            print(f"\n⚠️  Certificate {serial} was already revoked or compromised")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to compromise certificate: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1

def cmd_ca_issue_ocsp_cert(args):
    """Команда: micropki ca issue-ocsp-cert"""
    logger = setup_logger(args.log_file)

    try:
        logger.info("=" * 60)
        logger.info("OCSP Responder Certificate Issuance Started")
        logger.info("=" * 60)

        # Load CA certificate and key
        ca_cert = load_certificate(Path(args.ca_cert))
        ca_passphrase = load_passphrase_from_file(Path(args.ca_pass_file))
        ca_key = load_private_key_for_signing(Path(args.ca_key), ca_passphrase)

        logger.info(f"Subject: {args.subject}")
        logger.info(f"Key Type: {args.key_type}")
        logger.info(f"Key Size: {args.key_size}")
        logger.info(f"Validity Days: {args.validity_days}")

        # Create OCSP certificate (returns tuple: certificate, private_key)
        ocsp_cert, ocsp_private_key = create_ocsp_certificate(
            subject_dn=args.subject,
            ca_cert=ca_cert,
            ca_private_key=ca_key,
            key_type=args.key_type,
            key_size=args.key_size,
            validity_days=args.validity_days,
            san_list=args.san if args.san else None
        )

        # Save certificate
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)

        cert_path = out_dir / 'ocsp.cert.pem'
        save_certificate(ocsp_cert, cert_path)

        # Save private key (unencrypted for OCSP responder)
        key_path = out_dir / 'ocsp.key.pem'
        key_pem = ocsp_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        key_path.write_bytes(key_pem)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass

        logger.info(f"OCSP certificate saved to {cert_path}")
        logger.info(f"OCSP private key saved to {key_path}")
        logger.warning(f"Private key stored unencrypted - protect this file!")

        print(f"\n✅ OCSP responder certificate issued successfully!")
        print(f"   Certificate: {cert_path}")
        print(f"   Private key: {key_path} (⚠️ UNENCRYPTED)")
        print(f"   Validity: {args.validity_days} days")

        # Show certificate info
        print(f"\n📋 Certificate details:")
        os.system(f"openssl x509 -in {cert_path} -text -noout | grep -E '(Subject:|Not Before|Not After|X509v3 Extended Key Usage)' -A2")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to issue OCSP certificate: {str(e)}")
            logger.error(traceback.format_exc())
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_ocsp_serve(args):
    """Команда: micropki ocsp serve"""
    logger = setup_logger(args.log_file)

    try:
        run_ocsp_server(
            host=args.host,
            port=args.port,
            db_path=Path(args.db_path),
            ca_cert_path=Path(args.ca_cert),
            responder_cert_path=Path(args.responder_cert),
            responder_key_path=Path(args.responder_key),
            cache_ttl=args.cache_ttl,
            logger=logger,
            debug=args.debug
        )
        return 0

    except KeyboardInterrupt:
        print("\n\n🛑 OCSP responder stopped by user")
        return 0
    except Exception as e:
        if logger:
            logger.error(f"Failed to start OCSP responder: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_client_gen_csr(args):
    """Команда: micropki client gen-csr"""
    logger = setup_logger(args.log_file)

    try:
        out_key = Path(args.out_key)
        out_csr = Path(args.out_csr)

        logger.info(f"Generating {args.key_type} key (size: {args.key_size})")

        private_key, csr = generate_csr(
            subject_dn=args.subject,
            key_type=args.key_type,
            key_size=args.key_size,
            san_list=args.san if args.san else None,
            out_key=out_key,
            out_csr=out_csr,
            logger=logger
        )

        print(f"\n✅ CSR generated successfully!")
        print(f"   Private key: {out_key} (⚠️ UNENCRYPTED)")
        print(f"   CSR: {out_csr}")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to generate CSR: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_client_request_cert(args):
    """Команда: micropki client request-cert"""
    logger = setup_logger(args.log_file)

    try:
        csr_path = Path(args.csr)
        out_cert = Path(args.out_cert)

        if not csr_path.exists():
            print(f"❌ CSR file not found: {csr_path}", file=sys.stderr)
            return 1

        certificate = request_certificate(
            csr_path=csr_path,
            template=args.template,
            ca_url=args.ca_url,
            out_cert=out_cert,
            api_key=args.api_key,
            logger=logger
        )

        print(f"\n✅ Certificate issued successfully!")
        print(f"   Certificate: {out_cert}")
        print(f"   Serial: {format(certificate.serial_number, 'X')}")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to request certificate: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_client_validate(args):
    """Команда: micropki client validate"""
    logger = setup_logger(args.log_file)

    try:
        cert_path = Path(args.cert)
        untrusted_paths = [Path(p) for p in args.untrusted] if args.untrusted else []
        trusted_paths = [Path(args.trusted)] if args.trusted else []

        if not cert_path.exists():
            print(f"❌ Certificate not found: {cert_path}", file=sys.stderr)
            return 1

        validation_time = None
        if args.validation_time:
            from datetime import datetime
            validation_time = datetime.fromisoformat(args.validation_time)

        result = validate_certificate(
            cert_path=cert_path,
            untrusted_paths=untrusted_paths,
            trusted_paths=trusted_paths,
            validation_time=validation_time,
            check_revocation=(args.mode == 'full'),
            ocsp_url=args.ocsp_url,
            crl_url=args.crl_url,
            logger=logger
        )

        if args.format == 'json':
            print(json.dumps(result.to_dict(), indent=2))
        else:
            result.print_report()

        return 0 if result.passed else 1

    except Exception as e:
        if logger:
            logger.error(f"Failed to validate certificate: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_client_check_status(args):
    """Команда: micropki client check-status"""
    logger = setup_logger(args.log_file)

    try:
        cert_path = Path(args.cert)
        issuer_path = Path(args.ca_cert)

        if not cert_path.exists():
            print(f"❌ Certificate not found: {cert_path}", file=sys.stderr)
            return 1

        if not issuer_path.exists():
            print(f"❌ Issuer certificate not found: {issuer_path}", file=sys.stderr)
            return 1

        result = check_revocation_status(
            cert_path=cert_path,
            issuer_cert_path=issuer_path,
            ocsp_url=args.ocsp_url,
            crl_url=args.crl_url,
            logger=logger
        )

        print(f"\nCertificate: {result['serial']}")
        print(f"  Subject: {result['subject']}")
        print(f"  Status: {result['status'].upper()}")

        if result['status'] == 'revoked':
            print(f"  Revocation date: {result['revocation_date']}")
            print(f"  Revocation reason: {result['revocation_reason']}")
        print(f"  Check method: {result['method_used']}")

        return 0 if result['status'] != 'revoked' else 1

    except Exception as e:
        if logger:
            logger.error(f"Failed to check status: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_audit_query(args):
    """Команда: micropki audit query"""
    logger = setup_logger(args.log_file)

    try:
        out_dir = Path(args.out_dir) if args.out_dir else Path('./pki')
        audit_dir = out_dir / 'audit'

        if not audit_dir.exists():
            print(f"❌ Audit log not found: {audit_dir}", file=sys.stderr)
            return 1

        audit = AuditLogger(audit_dir, logger)

        entries = audit.query(
            from_time=getattr(args, 'from_time', None),
            to_time=getattr(args, 'to_time', None),
            level=getattr(args, 'level', None),
            operation=getattr(args, 'operation', None),
            serial=getattr(args, 'serial', None),
            limit=getattr(args, 'limit', 100)
        )

        if getattr(args, 'verify', False):
            is_valid, corrupted_idx = audit.verify()
            if not is_valid:
                print(f"⚠️  Audit log tampering detected at entry {corrupted_idx}!", file=sys.stderr)
                if getattr(args, 'format', 'table') != 'json':
                    return 1
            else:
                print("✅ Audit log integrity verified", file=sys.stderr)

        output_format = getattr(args, 'format', 'table')

        if output_format == 'json':
            import json
            print(json.dumps(entries, indent=2))
        elif output_format == 'csv':
            import csv
            if entries:
                writer = csv.DictWriter(sys.stdout, fieldnames=entries[0].keys())
                writer.writeheader()
                writer.writerows(entries)
        else:
            print("\n" + "=" * 120)
            print(f"{'Timestamp':<30} {'Level':<8} {'Operation':<20} {'Status':<10} {'Message':<40}")
            print("=" * 120)
            for entry in entries[:args.limit]:
                ts = entry['timestamp'][:19]
                level = entry['level'][:8]
                op = entry['operation'][:20]
                status = entry['status'][:10]
                msg = entry['message'][:40]
                print(f"{ts:<30} {level:<8} {op:<20} {status:<10} {msg:<40}")
            print("=" * 120)
            print(f"Total: {len(entries)} entries\n")

        return 0

    except Exception as e:
        if logger:
            logger.error(f"Failed to query audit log: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1


def cmd_audit_verify(args):
    """Команда: micropki audit verify"""
    logger = setup_logger(args.log_file)

    try:
        out_dir = Path(args.out_dir) if args.out_dir else Path('./pki')
        audit_dir = out_dir / 'audit'

        if not audit_dir.exists():
            print(f"❌ Audit log not found: {audit_dir}", file=sys.stderr)
            return 1

        audit = AuditLogger(audit_dir, logger)
        is_valid, corrupted_idx = audit.verify()

        if is_valid:
            print("✅ Audit log integrity verified - no tampering detected")
            return 0
        else:
            print(f"❌ Audit log tampering detected at entry {corrupted_idx}!", file=sys.stderr)
            return 1

    except Exception as e:
        if logger:
            logger.error(f"Failed to verify audit log: {str(e)}")
        print(f"\n❌ Error: {str(e)}", file=sys.stderr)
        return 1

def cmd_audit_detect_anomalies(args):
        """Команда: micropki audit detect-anomalies"""
        logger = setup_logger(args.log_file)

        try:
            out_dir = Path(args.out_dir) if args.out_dir else Path('./pki')
            audit_dir = out_dir / 'audit'

            if not audit_dir.exists():
                print(f"❌ Audit log not found: {audit_dir}", file=sys.stderr)
                return 1

            audit = AuditLogger(audit_dir, logger)
            result = audit.detect_anomalies(
                threshold=args.threshold,
                hours=args.hours
            )

            if args.format == 'json':
                import json
                print(json.dumps(result, indent=2))
            else:
                print("\n" + "=" * 60)
                print("ANOMALY DETECTION REPORT")
                print("=" * 60)
                print(f"Window: last {args.hours} hours")
                print(f"Threshold: {args.threshold} events per operation")
                print("-" * 60)
                print("STATISTICS:")
                for op, count in result['statistics'].items():
                    print(f"  {op}: {count}")
                print(f"\nUnique certificates: {result['unique_serials']}")

                if result['anomalies_detected']:
                    print("\n⚠️  ANOMALIES DETECTED:")
                    for anomaly in result['anomalies']:
                        print(
                            f"  - {anomaly['operation']}: {anomaly['count']} events (threshold: {anomaly['threshold']})")
                else:
                    print("\n✅ No anomalies detected")
                print("=" * 60)

            return 0

        except Exception as e:
            if logger:
                logger.error(f"Failed to detect anomalies: {str(e)}")
            print(f"\n❌ Error: {str(e)}", file=sys.stderr)
            return 1


def cmd_demo_run(args):
    """Команда: micropki demo run - запуск демо-скрипта"""
    import subprocess
    import sys
    from pathlib import Path

    demo_script = Path(__file__).parent.parent / 'demo.sh'

    if not demo_script.exists():
        print("❌ Demo script not found. Run from project root.", file=sys.stderr)
        return 1

    result = subprocess.run([str(demo_script)], capture_output=False)
    return result.returncode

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
      --san dns:example.com

  # Revoke a certificate
  micropki ca revoke 2A7F... --reason keyCompromise

  # Generate CRL
  micropki ca gen-crl --ca intermediate --next-update 7

  # Issue OCSP responder certificate
  micropki ca issue-ocsp-cert \\
      --ca-cert ./pki/certs/intermediate.cert.pem \\
      --ca-key ./pki/private/intermediate.key.pem \\
      --ca-pass-file ./secrets/intermediate.pass \\
      --subject "CN=OCSP Responder" \\
      --key-type rsa \\
      --key-size 2048 \\
      --san dns:localhost

  # Start OCSP responder
  micropki ocsp serve \\
      --ca-cert ./pki/certs/intermediate.cert.pem \\
      --responder-cert ./pki/certs/ocsp.cert.pem \\
      --responder-key ./pki/certs/ocsp.key.pem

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

    # ca revoke (Sprint 4)
    revoke_parser = ca_subparsers.add_parser('revoke', help='Revoke a certificate')
    revoke_parser.add_argument('serial', help='Certificate serial number (hex)')
    revoke_parser.add_argument('--reason', default='unspecified',
                               help='Revocation reason (default: unspecified)')
    revoke_parser.add_argument('--force', action='store_true', help='Skip confirmation')
    revoke_parser.add_argument('--db-path', default='./pki/micropki.db')
    revoke_parser.add_argument('--log-file')

    # ca gen-crl (Sprint 4)
    gen_crl_parser = ca_subparsers.add_parser('gen-crl', help='Generate CRL')
    gen_crl_parser.add_argument('--ca', required=True, choices=['root', 'intermediate'],
                                help='CA type')
    gen_crl_parser.add_argument('--next-update', type=int, default=7,
                                help='Days until next CRL update (default: 7)')
    gen_crl_parser.add_argument('--out-file', help='Custom output file path')
    gen_crl_parser.add_argument('--out-dir', default='./pki', help='Output directory (default: ./pki)')
    gen_crl_parser.add_argument('--db-path', default='./pki/micropki.db')
    gen_crl_parser.add_argument('--root-pass-file', help='Root CA passphrase file')
    gen_crl_parser.add_argument('--intermediate-pass-file', help='Intermediate CA passphrase file')
    gen_crl_parser.add_argument('--log-file')

    # ca check-revoked (Sprint 4)
    check_parser = ca_subparsers.add_parser('check-revoked', help='Check certificate status')
    check_parser.add_argument('serial', help='Certificate serial number (hex)')
    check_parser.add_argument('--db-path', default='./pki/micropki.db')
    check_parser.add_argument('--log-file')

    # ca issue-ocsp-cert (Sprint 5)
    ocsp_cert_parser = ca_subparsers.add_parser('issue-ocsp-cert', help='Issue OCSP responder certificate')
    ocsp_cert_parser.add_argument('--ca-cert', required=True, help='CA certificate path')
    ocsp_cert_parser.add_argument('--ca-key', required=True, help='CA private key path')
    ocsp_cert_parser.add_argument('--ca-pass-file', required=True, help='CA passphrase file')
    ocsp_cert_parser.add_argument('--subject', required=True, help='Distinguished Name')
    ocsp_cert_parser.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    ocsp_cert_parser.add_argument('--key-size', type=int, default=2048, help='Key size (RSA: 2048+, ECC: 256/384)')
    ocsp_cert_parser.add_argument('--san', action='append', help='Subject Alternative Name (DNS)')
    ocsp_cert_parser.add_argument('--out-dir', default='./pki/certs', help='Output directory')
    ocsp_cert_parser.add_argument('--validity-days', type=int, default=365, help='Validity period in days')
    ocsp_cert_parser.add_argument('--log-file', help='Log file path')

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
    repo_serve_parser.add_argument('--rate-limit', type=float, default=0,
                                   help='Requests per second per client (0 = disabled)')
    repo_serve_parser.add_argument('--rate-burst', type=int, default=10,
                                   help='Maximum burst size')
    # Subcommand: ocsp
    ocsp_parser = subparsers.add_parser('ocsp', help='OCSP responder commands')
    ocsp_subparsers = ocsp_parser.add_subparsers(dest='ocsp_command', help='OCSP commands')
    ocsp_subparsers.required = True

    ocsp_serve_parser = ocsp_subparsers.add_parser('serve', help='Start OCSP responder')
    ocsp_serve_parser.add_argument('--host', default='127.0.0.1')
    ocsp_serve_parser.add_argument('--port', type=int, default=8081)
    ocsp_serve_parser.add_argument('--db-path', default='./pki/micropki.db')
    ocsp_serve_parser.add_argument('--ca-cert', required=True, help='CA certificate path')
    ocsp_serve_parser.add_argument('--responder-cert', required=True, help='OCSP responder certificate path')
    ocsp_serve_parser.add_argument('--responder-key', required=True, help='OCSP responder private key path')
    ocsp_serve_parser.add_argument('--cache-ttl', type=int, default=60, help='Cache TTL in seconds')
    ocsp_serve_parser.add_argument('--debug', action='store_true')
    ocsp_serve_parser.add_argument('--log-file')

    # Subcommand: client
    client_parser = subparsers.add_parser('client', help='Client tools')
    client_subparsers = client_parser.add_subparsers(dest='client_command', help='Client commands')
    client_subparsers.required = True

    # client gen-csr
    gen_csr_parser = client_subparsers.add_parser('gen-csr', help='Generate CSR')
    gen_csr_parser.add_argument('--subject', required=True, help='Distinguished Name')
    gen_csr_parser.add_argument('--key-type', choices=['rsa', 'ecc'], default='rsa')
    gen_csr_parser.add_argument('--key-size', type=int, default=2048)
    gen_csr_parser.add_argument('--san', action='append')
    gen_csr_parser.add_argument('--out-key', default='./key.pem', help='Output private key')
    gen_csr_parser.add_argument('--out-csr', default='./request.csr.pem', help='Output CSR')
    gen_csr_parser.add_argument('--log-file')

    # client request-cert
    req_cert_parser = client_subparsers.add_parser('request-cert', help='Request certificate from CA')
    req_cert_parser.add_argument('--csr', required=True, help='CSR file path')
    req_cert_parser.add_argument('--template', required=True, choices=['server', 'client', 'code_signing'])
    req_cert_parser.add_argument('--ca-url', required=True, help='Repository base URL')
    req_cert_parser.add_argument('--api-key', help='API key for authentication')
    req_cert_parser.add_argument('--out-cert', default='./cert.pem', help='Output certificate')
    req_cert_parser.add_argument('--log-file')

    # client validate
    validate_parser = client_subparsers.add_parser('validate', help='Validate certificate chain')
    validate_parser.add_argument('--cert', required=True, help='Leaf certificate')
    validate_parser.add_argument('--untrusted', action='append', help='Intermediate certificate(s)')
    validate_parser.add_argument('--trusted', default='./pki/certs/ca.cert.pem', help='Trusted root certificate')
    validate_parser.add_argument('--validation-time', help='Validation time (ISO format)')
    validate_parser.add_argument('--mode', choices=['chain', 'full'], default='full')
    validate_parser.add_argument('--crl-url', help='CRL URL')
    validate_parser.add_argument('--ocsp-url', help='OCSP URL')
    validate_parser.add_argument('--format', choices=['text', 'json'], default='text')
    validate_parser.add_argument('--log-file')

    # client check-status
    check_status_parser = client_subparsers.add_parser('check-status', help='Check revocation status')
    check_status_parser.add_argument('--cert', required=True, help='Certificate to check')
    check_status_parser.add_argument('--ca-cert', required=True, help='Issuer CA certificate')
    check_status_parser.add_argument('--crl-url', help='CRL URL (overrides AIA)')
    check_status_parser.add_argument('--ocsp-url', help='OCSP URL (overrides AIA)')
    check_status_parser.add_argument('--log-file')

    # Subcommand: audit
    audit_parser = subparsers.add_parser('audit', help='Audit log commands')
    audit_subparsers = audit_parser.add_subparsers(dest='audit_command', help='Audit commands')
    audit_subparsers.required = True

    # audit query
    query_parser = audit_subparsers.add_parser('query', help='Query audit logs')
    query_parser.add_argument('--from', dest='from_time', help='Start timestamp (ISO 8601)')
    query_parser.add_argument('--to', dest='to_time', help='End timestamp (ISO 8601)')
    query_parser.add_argument('--level', choices=['INFO', 'WARNING', 'ERROR', 'AUDIT'], help='Log level')
    query_parser.add_argument('--operation', help='Operation type filter')
    query_parser.add_argument('--serial', help='Certificate serial filter')
    query_parser.add_argument('--format', choices=['table', 'json', 'csv'], default='table')
    query_parser.add_argument('--limit', type=int, default=100)
    query_parser.add_argument('--verify', action='store_true', help='Verify integrity')
    query_parser.add_argument('--out-dir', default='./pki', help='PKI directory')
    query_parser.add_argument('--log-file')

    # audit verify
    verify_parser = audit_subparsers.add_parser('verify', help='Verify audit log integrity')
    verify_parser.add_argument('--out-dir', default='./pki', help='PKI directory')
    verify_parser.add_argument('--log-file')

    # ca compromise (Sprint 7)
    compromise_parser = ca_subparsers.add_parser('compromise', help='Mark certificate as compromised')
    compromise_parser.add_argument('--cert', required=True, help='Certificate file path')
    compromise_parser.add_argument('--reason', default='keyCompromise', help='Compromise reason')
    compromise_parser.add_argument('--force', action='store_true', help='Skip confirmation')
    compromise_parser.add_argument('--db-path', default='./pki/micropki.db')
    compromise_parser.add_argument('--out-dir', default='./pki', help='PKI directory')
    compromise_parser.add_argument('--intermediate-pass-file', help='Intermediate CA passphrase file')
    compromise_parser.add_argument('--log-file')

    # audit detect-anomalies
    detect_parser = audit_subparsers.add_parser('detect-anomalies', help='Detect anomalies in audit log')
    detect_parser.add_argument('--threshold', type=int, default=10, help='Event threshold per hour')
    detect_parser.add_argument('--hours', type=int, default=1, help='Time window in hours')
    detect_parser.add_argument('--format', choices=['text', 'json'], default='text')
    detect_parser.add_argument('--out-dir', default='./pki', help='PKI directory')
    detect_parser.add_argument('--log-file')

    # Subcommand: demo
    demo_parser = subparsers.add_parser('demo', help='Demo commands')
    demo_subparsers = demo_parser.add_subparsers(dest='demo_command')
    demo_subparsers.required = True

    demo_run_parser = demo_subparsers.add_parser('run', help='Run complete demo')
    demo_run_parser.add_argument('--log-file', help='Log file path')

    args = parser.parse_args()

    # Route commands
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
        elif args.ca_command == 'revoke':
            return cmd_ca_revoke(args)
        elif args.ca_command == 'gen-crl':
            return cmd_ca_gen_crl(args)
        elif args.ca_command == 'check-revoked':
            return cmd_ca_check_revoked(args)
        elif args.ca_command == 'issue-ocsp-cert':
            return cmd_ca_issue_ocsp_cert(args)
        elif args.ca_command == 'compromise':  # Добавьте эту строку
            return cmd_ca_compromise(args)
    elif args.command == 'db' and args.db_command == 'init':
        return cmd_db_init(args)
    elif args.command == 'repo' and args.repo_command == 'serve':
        return cmd_repo_serve(args)
    elif args.command == 'ocsp' and args.ocsp_command == 'serve':
        return cmd_ocsp_serve(args)
    elif args.command == 'client':
        if args.client_command == 'gen-csr':
            return cmd_client_gen_csr(args)
        elif args.client_command == 'request-cert':
            return cmd_client_request_cert(args)
        elif args.client_command == 'validate':
            return cmd_client_validate(args)
        elif args.client_command == 'check-status':
            return cmd_client_check_status(args)
    elif args.command == 'audit':
        if args.audit_command == 'query':
            return cmd_audit_query(args)
        elif args.audit_command == 'verify':
            return cmd_audit_verify(args)
        elif args.audit_command == 'detect-anomalies':
            return cmd_audit_detect_anomalies(args)
        elif args.command == 'demo' and args.demo_command == 'run':
            return cmd_demo_run(args)

    parser.print_help()
    return 1


if __name__ == '__main__':
    sys.exit(main())