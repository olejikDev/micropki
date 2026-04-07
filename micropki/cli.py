#!/usr/bin/env python3
"""
MicroPKI - Command Line Interface
Sprint 2: Added issue-intermediate and issue-cert commands
"""

import argparse
import sys
from pathlib import Path

from .ca import (
    init_root_ca,
    issue_intermediate_ca,
    issue_end_entity_certificate,
)
from .logger import setup_logger
from .crypto_utils import validate_dn, validate_key_type_size


def main():
    parser = argparse.ArgumentParser(
        prog="micropki",
        description="MicroPKI - Minimal Public Key Infrastructure",
    )
    parser.add_argument(
        "--log-file",
        help="Path to log file (default: stderr)",
        default=None,
    )

    subparsers = parser.add_subparsers(dest="command", required=True, help="Subcommands")

    # ========== Sprint 1: ca init ==========
    ca_init_parser = subparsers.add_parser("ca", help="CA management")
    ca_subparsers = ca_init_parser.add_subparsers(dest="ca_command", required=True)

    init_parser = ca_subparsers.add_parser("init", help="Initialize Root CA")
    init_parser.add_argument("--subject", required=True, help="Distinguished Name")
    init_parser.add_argument("--key-type", choices=["rsa", "ecc"], default="rsa")
    init_parser.add_argument("--key-size", type=int, default=4096)
    init_parser.add_argument("--passphrase-file", required=True, help="File with passphrase")
    init_parser.add_argument("--out-dir", default="./pki", help="Output directory")
    init_parser.add_argument("--validity-days", type=int, default=3650)

    # ========== Sprint 2: ca issue-intermediate ==========
    issue_intermediate_parser = ca_subparsers.add_parser(
        "issue-intermediate",
        help="Create an Intermediate CA signed by Root CA"
    )
    issue_intermediate_parser.add_argument("--root-cert", required=True, help="Root CA certificate (PEM)")
    issue_intermediate_parser.add_argument("--root-key", required=True, help="Root CA encrypted private key")
    issue_intermediate_parser.add_argument("--root-pass-file", required=True, help="Root CA passphrase file")
    issue_intermediate_parser.add_argument("--subject", required=True, help="Intermediate CA Distinguished Name")
    issue_intermediate_parser.add_argument("--key-type", choices=["rsa", "ecc"], default="rsa")
    issue_intermediate_parser.add_argument("--key-size", type=int, default=4096)
    issue_intermediate_parser.add_argument("--passphrase-file", required=True, help="Intermediate CA passphrase")
    issue_intermediate_parser.add_argument("--out-dir", default="./pki")
    issue_intermediate_parser.add_argument("--validity-days", type=int, default=1825)
    issue_intermediate_parser.add_argument("--pathlen", type=int, default=0, help="Path length constraint")

    # ========== Sprint 2: ca issue-cert ==========
    issue_cert_parser = ca_subparsers.add_parser(
        "issue-cert",
        help="Issue an end-entity certificate from Intermediate CA"
    )
    issue_cert_parser.add_argument("--ca-cert", required=True, help="Intermediate CA certificate")
    issue_cert_parser.add_argument("--ca-key", required=True, help="Intermediate CA encrypted private key")
    issue_cert_parser.add_argument("--ca-pass-file", required=True, help="Intermediate CA passphrase")
    issue_cert_parser.add_argument("--template", required=True, choices=["server", "client", "code_signing"])
    issue_cert_parser.add_argument("--subject", required=True, help="Certificate subject DN")
    issue_cert_parser.add_argument("--san", action="append", help="SAN entries (e.g., dns:example.com)")
    issue_cert_parser.add_argument("--out-dir", default="./pki/certs")
    issue_cert_parser.add_argument("--validity-days", type=int, default=365)
    issue_cert_parser.add_argument("--csr", help="Optional: external CSR file to sign")

    # ========== Sprint 2: verify chain ==========
    verify_parser = subparsers.add_parser("verify", help="Verify certificate chain")
    verify_parser.add_argument("--cert", required=True, help="Certificate to verify")
    verify_parser.add_argument("--chain", action="append", help="Intermediate certificates")
    verify_parser.add_argument("--trust", required=True, help="Root CA certificate")

    args = parser.parse_args()

    # Setup logging
    logger = setup_logger(args.log_file)

    try:
        if args.command == "ca":
            if args.ca_command == "init":
                init_root_ca(
                    subject=args.subject,
                    key_type=args.key_type,
                    key_size=args.key_size,
                    passphrase_file=args.passphrase_file,
                    out_dir=args.out_dir,
                    validity_days=args.validity_days,
                    logger=logger,
                )
            elif args.ca_command == "issue-intermediate":
                issue_intermediate_ca(
                    root_cert_path=args.root_cert,
                    root_key_path=args.root_key,
                    root_pass_file=args.root_pass_file,
                    subject=args.subject,
                    key_type=args.key_type,
                    key_size=args.key_size,
                    passphrase_file=args.passphrase_file,
                    out_dir=args.out_dir,
                    validity_days=args.validity_days,
                    pathlen=args.pathlen,
                    logger=logger,
                )
            elif args.ca_command == "issue-cert":
                issue_end_entity_certificate(
                    ca_cert_path=args.ca_cert,
                    ca_key_path=args.ca_key,
                    ca_pass_file=args.ca_pass_file,
                    template_name=args.template,
                    subject=args.subject,
                    san_entries=args.san or [],
                    out_dir=args.out_dir,
                    validity_days=args.validity_days,
                    csr_path=args.csr,
                    logger=logger,
                )
        elif args.command == "verify":
            from .chain import verify_chain
            verify_chain(args.cert, args.chain or [], args.trust, logger)

    except Exception as e:
        logger.error(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()