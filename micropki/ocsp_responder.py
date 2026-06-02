"""OCSP responder HTTP server - Simplified"""

import logging
from pathlib import Path
from flask import Flask, request, jsonify

from .database import CertificateDatabase
from .certificates import load_certificate
from .csr import load_private_key_for_signing
from .ocsp import OCSPResponder


def create_ocsp_app(
    db_path: Path,
    ca_cert_path: Path,
    responder_cert_path: Path,
    responder_key_path: Path,
    cache_ttl: int,
    logger: logging.Logger
) -> Flask:
    app = Flask(__name__)

    db = CertificateDatabase(db_path)
    ca_cert = load_certificate(ca_cert_path)
    responder_cert = load_certificate(responder_cert_path)
    responder_key = load_private_key_for_signing(responder_key_path, None)

    responder = OCSPResponder(db, ca_cert, responder_cert, responder_key, cache_ttl, logger)

    @app.route('/ocsp/<serial_hex>', methods=['GET'])
    def ocsp_get(serial_hex):
        """GET endpoint for certificate status (simplified)"""
        result = responder.handle_request(serial_hex, request.remote_addr)
        return jsonify(result)

    @app.route('/ocsp', methods=['POST', 'GET'])
    def ocsp_handler():
        """OCSP endpoint - returns JSON status"""
        if request.method == 'GET':
            serial_hex = request.args.get('serial')
            if not serial_hex:
                return jsonify({'error': 'Missing serial parameter'}), 400
            result = responder.handle_request(serial_hex, request.remote_addr)
            return jsonify(result)

        elif request.method == 'POST':
            data = request.get_json()
            if not data or 'serial' not in data:
                return jsonify({'error': 'Missing serial in request body'}), 400
            result = responder.handle_request(data['serial'], request.remote_addr)
            return jsonify(result)

    @app.route('/health', methods=['GET'])
    def health():
        return {'status': 'healthy', 'service': 'OCSP Responder'}, 200

    return app


def run_ocsp_server(
    host: str,
    port: int,
    db_path: Path,
    ca_cert_path: Path,
    responder_cert_path: Path,
    responder_key_path: Path,
    cache_ttl: int,
    logger: logging.Logger,
    debug: bool = False
):
    db_path_abs = Path(db_path).resolve()
    ca_cert_path_abs = Path(ca_cert_path).resolve()
    responder_cert_path_abs = Path(responder_cert_path).resolve()
    responder_key_path_abs = Path(responder_key_path).resolve()

    logger.info(f"[OCSP] Starting OCSP responder on {host}:{port}")
    logger.info(f"[OCSP] Database: {db_path_abs}")

    app = create_ocsp_app(db_path_abs, ca_cert_path_abs, responder_cert_path_abs,
                          responder_key_path_abs, cache_ttl, logger)

    app.run(host=host, port=port, debug=debug, threaded=True)