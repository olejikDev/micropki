"""HTTP repository server for certificate distribution"""

import logging
import os
from pathlib import Path
from flask import Flask, request, jsonify, send_file, abort
from flask_cors import CORS
import io
from typing import Optional

from .database import CertificateDatabase


def create_repository_app(
    db: CertificateDatabase,
    cert_dir: Path,
    logger: logging.Logger
) -> Flask:
    """
    Create Flask application for certificate repository

    Args:
        db: Certificate database instance
        cert_dir: Directory containing CA certificates
        logger: Logger instance

    Returns:
        Flask application
    """
    app = Flask(__name__)
    CORS(app)  # Enable CORS for browser testing

    # Convert to absolute path and resolve
    cert_dir_abs = Path(cert_dir).resolve()
    logger.info(f"[HTTP] Certificate directory (absolute): {cert_dir_abs}")

    @app.before_request
    def log_request():
        """Log all HTTP requests"""
        logger.info(f"[HTTP] {request.method} {request.path} from {request.remote_addr}")

    @app.route('/certificate/<serial_hex>', methods=['GET'])
    def get_certificate(serial_hex: str):
        """
        Retrieve certificate by serial number

        GET /certificate/<serial_hex>

        Returns:
            PEM certificate or 404/400 error
        """
        # Validate hex format
        try:
            if not serial_hex or not all(c in '0123456789ABCDEFabcdef' for c in serial_hex):
                raise ValueError("Invalid hex characters")
            int(serial_hex, 16)  # Validate conversion
        except ValueError:
            logger.warning(f"[HTTP] Invalid serial format: {serial_hex}")
            return "Invalid serial number format. Use hexadecimal only.\n", 400

        # Query database
        cert_record = db.get_certificate_by_serial(serial_hex.upper())

        if not cert_record:
            logger.warning(f"[HTTP] Certificate not found: {serial_hex}")
            return "Certificate not found\n", 404

        # Check if revoked (still return certificate but with warning)
        if cert_record['status'] == 'revoked':
            logger.info(f"[HTTP] Revoked certificate requested: {serial_hex}")

        # Return PEM certificate
        response = app.response_class(
            cert_record['cert_pem'],
            mimetype='application/x-pem-file'
        )
        response.headers['Content-Disposition'] = f'inline; filename="{serial_hex}.pem"'
        return response

    @app.route('/ca/<level>', methods=['GET'])
    def get_ca_certificate(level: str):
        """
        Retrieve CA certificate by level

        GET /ca/root
        GET /ca/intermediate

        Returns:
            PEM CA certificate or 404
        """
        if level not in ['root', 'intermediate']:
            return f"Invalid CA level: {level}. Use 'root' or 'intermediate'.\n", 400

        # Build path to certificate file
        if level == 'root':
            cert_filename = "ca.cert.pem"
        else:  # intermediate
            cert_filename = f"{level}.cert.pem"

        # Try multiple possible locations
        possible_paths = [
            cert_dir_abs / cert_filename,
            Path.cwd() / "pki" / "certs" / cert_filename,
            Path.cwd() / cert_filename,
        ]

        cert_file = None
        for path in possible_paths:
            if path.exists():
                cert_file = path
                logger.info(f"[HTTP] Found CA certificate at: {cert_file}")
                break

        if not cert_file or not cert_file.exists():
            logger.warning(f"[HTTP] CA certificate not found. Tried: {possible_paths}")
            return f"{level.capitalize()} CA certificate not found\n", 404

        logger.info(f"[HTTP] Serving CA certificate: {cert_file}")

        try:
            return send_file(
                cert_file,
                mimetype='application/x-pem-file',
                as_attachment=False
            )
        except Exception as e:
            logger.error(f"[HTTP] Error serving CA certificate: {e}")
            return "Error serving certificate\n", 500

    @app.route('/crl', methods=['GET'])
    def get_crl():
        """
        Get CRL for a CA (Sprint 4)

        GET /crl (defaults to intermediate)
        GET /crl?ca=root
        GET /crl?ca=intermediate
        """
        ca_type = request.args.get('ca', 'intermediate')

        if ca_type not in ['root', 'intermediate']:
            return f"Invalid CA type: {ca_type}. Use 'root' or 'intermediate'.\n", 400

        # Build path to CRL file
        crl_dir = cert_dir_abs.parent / 'crl'
        crl_file = crl_dir / f"{ca_type}.crl.pem"

        # Try alternative locations
        if not crl_file.exists():
            crl_file = Path.cwd() / 'pki' / 'crl' / f"{ca_type}.crl.pem"

        if not crl_file.exists():
            logger.warning(f"[HTTP] CRL not found: {crl_file}")
            return f"{ca_type.capitalize()} CRL not found\n", 404

        logger.info(f"[HTTP] Serving CRL: {crl_file}")

        # Set caching headers based on file modification time
        from datetime import datetime, timezone
        mtime = datetime.fromtimestamp(crl_file.stat().st_mtime, tz=timezone.utc)

        response = send_file(
            crl_file,
            mimetype='application/pkix-crl',
            as_attachment=False,
            last_modified=mtime
        )

        # Add cache control
        response.headers['Cache-Control'] = 'max-age=3600'  # 1 hour
        response.headers['Content-Type'] = 'application/pkix-crl'

        return response

    @app.route('/search', methods=['GET'])
    def search_certificates():
        """
        Search certificates by subject or status

        GET /search?subject=example&status=valid

        Returns:
            JSON list of matching certificates
        """
        subject = request.args.get('subject', '')
        status = request.args.get('status')

        certs = db.list_certificates(status=status, limit=1000)

        if subject:
            certs = [c for c in certs if subject.lower() in c['subject'].lower()]

        results = [{
            'serial_hex': c['serial_hex'],
            'subject': c['subject'],
            'issuer': c['issuer'],
            'status': c['status'],
            'not_before': c['not_before'],
            'not_after': c['not_after']
        } for c in certs]

        return jsonify(results)

    @app.route('/health', methods=['GET'])
    def health_check():
        """Health check endpoint"""
        return jsonify({
            'status': 'healthy',
            'database': str(db.db_path),
            'cert_dir': str(cert_dir_abs)
        })

    @app.route('/stats', methods=['GET'])
    def get_stats():
        """Get database statistics"""
        stats = db.get_statistics()
        return jsonify(stats)

    @app.route('/certificates', methods=['GET'])
    def list_certificates():
        """
        List all certificates with pagination

        GET /certificates?limit=10&offset=0&status=valid

        Returns:
            JSON list of certificates
        """
        limit = request.args.get('limit', 100, type=int)
        offset = request.args.get('offset', 0, type=int)
        status = request.args.get('status')

        certs = db.list_certificates(status=status, limit=limit, offset=offset)

        results = [{
            'serial_hex': c['serial_hex'],
            'subject': c['subject'],
            'issuer': c['issuer'],
            'status': c['status'],
            'not_before': c['not_before'],
            'not_after': c['not_after'],
            'created_at': c['created_at']
        } for c in certs]

        return jsonify({
            'total': len(results),
            'limit': limit,
            'offset': offset,
            'certificates': results
        })

    @app.route('/', methods=['GET'])
    def root():
        """Root endpoint with API information"""
        return jsonify({
            'name': 'MicroPKI Repository',
            'version': '0.4.0',
            'endpoints': {
                'GET /health': 'Health check',
                'GET /stats': 'Database statistics',
                'GET /certificate/<serial>': 'Get certificate by serial',
                'GET /ca/root': 'Get Root CA certificate',
                'GET /ca/intermediate': 'Get Intermediate CA certificate',
                'GET /crl': 'Get CRL (use ?ca=root or ?ca=intermediate)',
                'GET /search': 'Search certificates',
                'GET /certificates': 'List certificates',
            }
        })

    @app.errorhandler(404)
    def not_found(error):
        return "Not found\n", 404

    @app.errorhandler(500)
    def internal_error(error):
        logger.error(f"[HTTP] Internal error: {error}")
        return "Internal server error\n", 500

    @app.errorhandler(405)
    def method_not_allowed(error):
        return "Method not allowed\n", 405

    return app


def run_repository_server(
    host: str,
    port: int,
    db_path: Path,
    cert_dir: Path,
    logger: logging.Logger,
    debug: bool = False
):
    """
    Run the repository HTTP server

    Args:
        host: Bind address
        port: TCP port
        db_path: Path to SQLite database
        cert_dir: Directory with CA certificates
        logger: Logger instance
        debug: Enable debug mode
    """
    # Convert to absolute paths
    db_path_abs = Path(db_path).resolve()
    cert_dir_abs = Path(cert_dir).resolve()

    logger.info(f"[HTTP] Database path (absolute): {db_path_abs}")
    logger.info(f"[HTTP] Cert directory (absolute): {cert_dir_abs}")

    # Check if database exists
    if not db_path_abs.exists():
        logger.error(f"[HTTP] Database not found: {db_path_abs}")
        raise FileNotFoundError(f"Database not found: {db_path_abs}")

    # Initialize database
    db = CertificateDatabase(db_path_abs)

    # Create Flask app
    app = create_repository_app(db, cert_dir_abs, logger)

    # Start server
    logger.info(f"[HTTP] Starting repository server on {host}:{port}")

    # Run the server
    app.run(host=host, port=port, debug=debug, threaded=True)