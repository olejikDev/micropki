"""Revocation checking using CRL and OCSP"""

import requests
from datetime import datetime, timezone, timedelta
from typing import Optional, Tuple, List
from urllib.parse import urlparse
import base64

from cryptography import x509
from cryptography.x509.ocsp import OCSPRequestBuilder, load_der_ocsp_response
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.backends import default_backend


class RevocationChecker:
    """Check certificate revocation status using CRL and OCSP"""

    def __init__(self, logger=None):
        self.logger = logger

    def get_ocsp_url(self, cert: x509.Certificate) -> Optional[str]:
        """Extract OCSP URL from AIA extension"""
        try:
            aia = cert.extensions.get_extension_for_class(
                x509.AuthorityInformationAccess
            )
            for desc in aia.value:
                if desc.access_method == x509.oid.AuthorityInformationAccessOID.OCSP:
                    return desc.access_location.value
        except x509.extensions.ExtensionNotFound:
            pass
        return None

    def get_crl_urls(self, cert: x509.Certificate) -> List[str]:
        """Extract CRL distribution points from certificate"""
        urls = []
        try:
            cdp = cert.extensions.get_extension_for_class(
                x509.CRLDistributionPoints
            )
            for point in cdp.value:
                for name in point.full_name:
                    if isinstance(name, x509.UniformResourceIdentifier):
                        urls.append(name.value)
        except x509.extensions.ExtensionNotFound:
            pass
        return urls

    def check_ocsp(
        self,
        cert: x509.Certificate,
        issuer_cert: x509.Certificate,
        ocsp_url: Optional[str] = None
    ) -> Tuple[str, Optional[str], Optional[str]]:
        """
        Check certificate status via OCSP

        Returns:
            Tuple of (status, revocation_date, revocation_reason)
        """
        if not ocsp_url:
            ocsp_url = self.get_ocsp_url(cert)
            if not ocsp_url:
                if self.logger:
                    self.logger.debug("No OCSP URL found in certificate")
                return 'unknown', None, None

        try:
            # Build OCSP request
            builder = OCSPRequestBuilder()
            builder = builder.add_certificate(cert, issuer_cert, hashes.SHA256())
            request = builder.build()
            request_der = request.public_bytes(serialization.Encoding.DER)

            # Send request
            if self.logger:
                self.logger.info(f"OCSP request to {ocsp_url}")

            response = requests.post(
                ocsp_url,
                data=request_der,
                headers={'Content-Type': 'application/ocsp-request'},
                timeout=10
            )

            if response.status_code != 200:
                if self.logger:
                    self.logger.warning(f"OCSP responder returned {response.status_code}")
                return 'unknown', None, None

            # Parse response
            ocsp_response = load_der_ocsp_response(response.content)

            # Check response status
            if ocsp_response.response_status.value != 0:  # successful
                if self.logger:
                    self.logger.warning(f"OCSP response status: {ocsp_response.response_status.value}")
                return 'unknown', None, None

            # Get certificate status
            for single_response in ocsp_response.certificate_status:
                if single_response.certificate_status == 'good':
                    if self.logger:
                        self.logger.info("OCSP status: good")
                    return 'good', None, None
                elif single_response.certificate_status == 'revoked':
                    revocation_time = single_response.revocation_time
                    reason = single_response.revocation_reason
                    if self.logger:
                        self.logger.info(f"OCSP status: revoked (reason: {reason})")
                    return 'revoked', revocation_time.isoformat() if revocation_time else None, str(reason) if reason else None

            return 'unknown', None, None

        except requests.exceptions.RequestException as e:
            if self.logger:
                self.logger.warning(f"OCSP request failed: {e}")
            return 'unknown', None, None
        except Exception as e:
            if self.logger:
                self.logger.warning(f"OCSP check failed: {e}")
            return 'unknown', None, None

    def check_crl(
        self,
        cert: x509.Certificate,
        issuer_cert: x509.Certificate,
        crl_url: Optional[str] = None,
        crl_data: Optional[bytes] = None
    ) -> Tuple[str, Optional[str], Optional[str]]:
        """
        Check certificate status via CRL

        Returns:
            Tuple of (status, revocation_date, revocation_reason)
        """
        try:
            # Load CRL
            if crl_data:
                crl = x509.load_pem_x509_crl(crl_data, default_backend())
                if self.logger:
                    self.logger.info("CRL loaded from provided data")
            elif crl_url:
                if self.logger:
                    self.logger.info(f"Fetching CRL from {crl_url}")
                response = requests.get(crl_url, timeout=10)
                if response.status_code != 200:
                    if self.logger:
                        self.logger.warning(f"CRL fetch returned {response.status_code}")
                    return 'unknown', None, None
                crl = x509.load_pem_x509_crl(response.content, default_backend())
            else:
                crl_urls = self.get_crl_urls(cert)
                if not crl_urls:
                    if self.logger:
                        self.logger.debug("No CRL URLs found in certificate")
                    return 'unknown', None, None
                if self.logger:
                    self.logger.info(f"Fetching CRL from {crl_urls[0]}")
                response = requests.get(crl_urls[0], timeout=10)
                if response.status_code != 200:
                    return 'unknown', None, None
                crl = x509.load_pem_x509_crl(response.content, default_backend())

            # Verify CRL signature
            try:
                issuer_public_key = issuer_cert.public_key()
                if isinstance(issuer_public_key, rsa.RSAPublicKey):
                    issuer_public_key.verify(
                        crl.signature,
                        crl.tbs_certlist_bytes,
                        padding.PKCS1v15(),
                        crl.signature_hash_algorithm
                    )
                else:
                    issuer_public_key.verify(
                        crl.signature,
                        crl.tbs_certlist_bytes,
                        crl.signature_hash_algorithm
                    )
                if self.logger:
                    self.logger.info("CRL signature verified")
            except Exception as e:
                if self.logger:
                    self.logger.warning(f"CRL signature verification failed: {e}")
                return 'unknown', None, None

            # Check CRL freshness
            now = datetime.now(timezone.utc)
            try:
                # Use UTC version if available, otherwise fall back to naive
                if hasattr(crl, 'next_update_utc') and crl.next_update_utc:
                    crl_next_update = crl.next_update_utc
                elif crl.next_update:
                    crl_next_update = crl.next_update.replace(tzinfo=timezone.utc)
                else:
                    crl_next_update = None

                if crl_next_update and crl_next_update < now:
                    if self.logger:
                        self.logger.warning(f"CRL is expired (next_update: {crl_next_update})")
            except Exception as e:
                if self.logger:
                    self.logger.debug(f"Could not check CRL freshness: {e}")

            # Check if certificate is revoked
            serial_number = cert.serial_number
            for revoked in crl:
                if revoked.serial_number == serial_number:
                    reason = None
                    try:
                        for ext in revoked.extensions:
                            if ext.oid.dotted_string == '2.5.29.21':  # CRL Reason
                                reason = str(ext.value)
                    except:
                        pass
                    if self.logger:
                        self.logger.info(f"Certificate found in CRL (reason: {reason})")

                    # Get revocation date (handle both naive and aware)
                    if hasattr(revoked, 'revocation_date_utc') and revoked.revocation_date_utc:
                        rev_date = revoked.revocation_date_utc.isoformat()
                    elif revoked.revocation_date:
                        rev_date = revoked.revocation_date.replace(tzinfo=timezone.utc).isoformat()
                    else:
                        rev_date = None

                    return 'revoked', rev_date, reason

            if self.logger:
                self.logger.info("Certificate not found in CRL - good")
            return 'good', None, None

        except requests.exceptions.RequestException as e:
            if self.logger:
                self.logger.warning(f"CRL fetch failed: {e}")
            return 'unknown', None, None
        except Exception as e:
            if self.logger:
                self.logger.warning(f"CRL check failed: {e}")
            return 'unknown', None, None

    def check_status(
        self,
        cert: x509.Certificate,
        issuer_cert: x509.Certificate,
        ocsp_url: Optional[str] = None,
        crl_url: Optional[str] = None,
        prefer_ocsp: bool = True
    ) -> Tuple[str, Optional[str], Optional[str], str]:
        """
        Check revocation status with fallback (OCSP first, then CRL)

        Returns:
            Tuple of (status, revocation_date, revocation_reason, method_used)
        """
        method_used = 'none'

        # Try OCSP first if preferred
        if prefer_ocsp:
            if self.logger:
                self.logger.info("Attempting OCSP check...")
            status, rev_date, rev_reason = self.check_ocsp(cert, issuer_cert, ocsp_url)
            if status != 'unknown':
                method_used = 'ocsp'
                if self.logger:
                    self.logger.info(f"OCSP successful: {status}")
                return status, rev_date, rev_reason, method_used
            if self.logger:
                self.logger.info("OCSP failed or unknown, falling back to CRL")

        # Fallback to CRL
        if self.logger:
            self.logger.info("Attempting CRL check...")
        status, rev_date, rev_reason = self.check_crl(cert, issuer_cert, crl_url)
        if status != 'unknown':
            method_used = 'crl'
            if self.logger:
                self.logger.info(f"CRL successful: {status}")
            return status, rev_date, rev_reason, method_used

        if self.logger:
            self.logger.warning("Both OCSP and CRL checks failed")
        return 'unknown', None, None, 'none'