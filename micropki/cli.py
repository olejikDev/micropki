"""Command-line interface for MicroPKI."""

import argparse
import sys
import os
from pathlib import Path

from .ca import RootCA
from .certificates import load_certificate, verify_self_signed


def validate_args(args):
    """
    Validate command-line arguments.

    Args:
        args: Parsed arguments

    Returns:
        bool: True if validation passes

    Raises:
        ValueError: If validation fails
    """
    # Check subject
    if not args.subject or not args.subject.strip():
        raise ValueError("--subject must be provided and non-empty")

    # Check key type and size
    if args.key_type not in ['rsa', 'ecc']:
        raise ValueError(f"--key-type must be 'rsa' or 'ecc', got '{args.key_type}'")

    if args.key_type == 'rsa' and args.key_size != 4096:
        raise ValueError(f"RSA key size must be 4096 bits, got {args.key_size}")

    if args.key_type == 'ecc' and args.key_size != 384:
        raise ValueError(f"ECC key size must be 384 bits (P-384), got {args.key_size}")

    # Check passphrase file
    if not os.path.exists(args.passphrase_file):
        raise ValueError(f"Passphrase file not found: {args.passphrase_file}")

    if not os.access(args.passphrase_file, os.R_OK):
        raise ValueError(f"Passphrase file not readable: {args.passphrase_file}")

    # Check output directory
    out_dir = Path(args.out_dir)
    if out_dir.exists():
        if not os.access(args.out_dir, os.W_OK):
            raise ValueError(f"Output directory not writable: {args.out_dir}")

    # Check validity days
    if args.validity_days <= 0:
        raise ValueError(f"--validity-days must be positive, got {args.validity_days}")

    return True


def check_overwrite(out_dir: Path, force: bool) -> bool:
    """
    Check if output files already exist and handle overwrite.

    Args:
        out_dir: Output directory
        force: Force overwrite without confirmation

    Returns:
        True if operation should proceed, False otherwise
    """
    private_dir = out_dir / 'private'
    certs_dir = out_dir / 'certs'

    existing_files = []
    if (private_dir / 'ca.key.pem').exists():
        existing_files.append('private/ca.key.pem')
    if (certs_dir / 'ca.cert.pem').exists():
        existing_files.append('certs/ca.cert.pem')
    if (out_dir / 'policy.txt').exists():
        existing_files.append('policy.txt')

    if not existing_files:
        return True

    if force:
        print(f"Warning: Overwriting existing files: {', '.join(existing_files)}", file=sys.stderr)
        return True

    print(f"The following files already exist: {', '.join(existing_files)}", file=sys.stderr)
    response = input("Overwrite? [y/N]: ").strip().lower()
    return response in ['y', 'yes']


def ca_init(args):
    """Handle 'ca init' subcommand."""
    try:
        # Validate arguments
        validate_args(args)

        # Check for overwrite
        out_dir = Path(args.out_dir)
        if not check_overwrite(out_dir, args.force):
            print("Operation cancelled.", file=sys.stderr)
            return 1

        # Initialize Root CA
        ca = RootCA(
            subject=args.subject,
            key_type=args.key_type,
            key_size=args.key_size,
            passphrase_file=args.passphrase_file,
            out_dir=args.out_dir,
            validity_days=args.validity_days,
            log_file=args.log_file
        )

        # Run initialization
        ca.initialize()

        print(f"\n✓ Root CA successfully initialized in {args.out_dir}")
        print(f"  - Private key: {ca.key_path}")
        print(f"  - Certificate: {ca.cert_path}")
        print(f"  - Policy file: {ca.policy_path}")

        return 0

    except Exception as e:
        print(f"\n✗ Error: {str(e)}", file=sys.stderr)
        return 1


def ca_verify(args):
    """Handle 'ca verify' subcommand."""
    try:
        cert_path = Path(args.cert)

        if not cert_path.exists():
            print(f"Error: Certificate file not found: {cert_path}", file=sys.stderr)
            return 1

        print(f"Verifying certificate: {cert_path}")

        # Load certificate
        certificate = load_certificate(cert_path)

        # Verify self-signed
        is_valid, message = verify_self_signed(certificate)

        if is_valid:
            print(f"✓ {message}")
            print(f"  - Subject: {certificate.subject}")
            print(f"  - Issuer: {certificate.issuer}")
            print(f"  - Serial: {certificate.serial_number:x}")
            print(f"  - Valid from: {certificate.not_valid_before_utc}")
            print(f"  - Valid until: {certificate.not_valid_after_utc}")
            return 0
        else:
            print(f"✗ {message}", file=sys.stderr)
            return 1

    except Exception as e:
        print(f"✗ Verification error: {str(e)}", file=sys.stderr)
        return 1


def main():
    """Main entry point for MicroPKI CLI."""
    parser = argparse.ArgumentParser(
        prog='micropki',
        description='MicroPKI - A minimal Public Key Infrastructure implementation',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    # Create subparsers for commands
    subparsers = parser.add_subparsers(dest='command', help='Subcommands')

    # 'ca init' subcommand
    ca_parser = subparsers.add_parser('init', help='Initialize Root CA')
    ca_parser.add_argument(
        '--subject',
        required=True,
        help='Distinguished Name (e.g., "/CN=My Root CA" or "CN=My Root CA,O=Demo")'
    )
    ca_parser.add_argument(
        '--key-type',
        choices=['rsa', 'ecc'],
        default='rsa',
        help='Key type (default: rsa)'
    )
    ca_parser.add_argument(
        '--key-size',
        type=int,
        default=4096,
        help='Key size in bits (RSA: 4096, ECC: 384) (default: 4096)'
    )
    ca_parser.add_argument(
        '--passphrase-file',
        required=True,
        help='Path to file containing passphrase for private key encryption'
    )
    ca_parser.add_argument(
        '--out-dir',
        default='./pki',
        help='Output directory (default: ./pki)'
    )
    ca_parser.add_argument(
        '--validity-days',
        type=int,
        default=3650,
        help='Validity period in days (default: 3650 ≈ 10 years)'
    )
    ca_parser.add_argument(
        '--log-file',
        help='Optional path to log file (default: stderr)'
    )
    ca_parser.add_argument(
        '--force',
        action='store_true',
        help='Force overwrite of existing files without confirmation'
    )
    ca_parser.set_defaults(func=ca_init)

    # 'ca verify' subcommand
    verify_parser = subparsers.add_parser('verify', help='Verify a certificate')
    verify_parser.add_argument(
        '--cert',
        required=True,
        help='Path to certificate file to verify'
    )
    verify_parser.set_defaults(func=ca_verify)

    # Parse arguments
    args = parser.parse_args()

    # If no command provided, show help
    if not args.command:
        parser.print_help()
        return 1

    # Execute the command handler
    if hasattr(args, 'func'):
        return args.func(args)
    else:
        parser.print_help()
        return 1


if __name__ == '__main__':
    sys.exit(main())