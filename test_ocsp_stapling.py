import datetime
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp


def _generate_root(private_key=None, algorithm=hashes.SHA256()):
    from cryptography.hazmat.backends.openssl.backend import backend

    if private_key is None:
        private_key = ec.SECP256R1().generate_private_key()

    subject = x509.Name([
        x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test CA"),
    ])

    builder = (
        x509.CertificateBuilder()
        .serial_number(123456789)
        .issuer_name(subject)
        .subject_name(subject)
        .public_key(private_key.public_key())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
    )

    cert = builder.sign(private_key, algorithm, backend)
    return cert, private_key


def _generate_cert(ca_cert, ca_private_key, algorithm=hashes.SHA256()):
    from cryptography.hazmat.backends.openssl.backend import backend

    private_key = ec.SECP256R1().generate_private_key()
    
    subject = x509.Name([
        x509.NameAttribute(x509.NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test Cert"),
    ])

    builder = (
        x509.CertificateBuilder()
        .serial_number(987654321)
        .issuer_name(ca_cert.subject)
        .subject_name(subject)
        .public_key(private_key.public_key())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365))
    )

    cert = builder.sign(ca_private_key, algorithm, backend)
    return cert, private_key


def test_valid_ocsp_stapling():
    print("Testing valid OCSP stapling...")
    
    # Create CA and end-entity cert
    ca_cert, ca_private_key = _generate_root()
    ee_cert, ee_private_key = _generate_cert(ca_cert, ca_private_key)
    
    # Create OCSP response
    builder = ocsp.OCSPResponseBuilder()
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.NAME, ca_cert)
    builder = builder.add_response(
        ee_cert, ca_cert, hashes.SHA256(), ocsp.OCSPCertStatus.GOOD, 
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1),
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
    )
    
    ocsp_resp = builder.sign(ca_private_key, hashes.SHA256())
    
    # Verify OCSP stapling
    verifier = ocsp.OCSPStaplingVerifier(ocsp_resp.public_bytes(encoding=x509.Encoding.DER))
    result = verifier.verify(ee_cert, ca_cert, allow_soft_fail=False)
    
    print(f"Verification result: {result}")
    return result


if __name__ == "__main__":
    test_valid_ocsp_stapling()
