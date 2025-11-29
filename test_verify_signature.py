import datetime
import os
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from cryptography.hazmat.backends import default_backend

# Generate a root CA certificate
root_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)

root_subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"),
    x509.NameAttribute(NameOID.COMMON_NAME, "Test CA Root"),
])

root_cert = x509.CertificateBuilder().subject_name(
    root_subject
).issuer_name(
    issuer
).public_key(
    root_private_key.public_key()
).serial_number(
    x509.random_serial_number()
).not_valid_before(
    datetime.datetime.utcnow()
).not_valid_after(
    datetime.datetime.utcnow() + datetime.timedelta(days=365)
).add_extension(
    x509.BasicConstraints(ca=True, path_length=None), critical=True,
).sign(root_private_key, hashes.SHA256(), default_backend())

# Generate an end-entity certificate
end_entity_private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
    backend=default_backend()
)

end_entity_subject = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "California"),
    x509.NameAttribute(NameOID.LOCALITY_NAME, "San Francisco"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
    x509.NameAttribute(NameOID.COMMON_NAME, "test.example.com"),
])

end_entity_cert = x509.CertificateBuilder().subject_name(
    end_entity_subject
).issuer_name(
    root_subject
).public_key(
    end_entity_private_key.public_key()
).serial_number(
    x509.random_serial_number()
).not_valid_before(
    datetime.datetime.utcnow()
).not_valid_after(
    datetime.datetime.utcnow() + datetime.timedelta(days=30)
).add_extension(
    x509.SubjectAlternativeName([x509.DNSName("test.example.com")]), critical=False,
).sign(root_private_key, hashes.SHA256(), default_backend())

# Create an OCSP response
from cryptography import ocsp

builder = ocsp.OCSPResponseBuilder()
builder = builder.add_response(
    end_entity_cert,
    root_cert,
    hashes.SHA256(),
    ocsp.OCSPCertStatus.GOOD,
    datetime.datetime.utcnow(),
    datetime.datetime.utcnow() + datetime.timedelta(days=7),
    None,
    None,
)

ocsp_response = builder.sign(root_private_key, hashes.SHA256(), default_backend())

# Test the verify_signature method
print("Testing verify_signature method...")
try:
    # Create an OCSPResponse object
    ocsp_resp = ocsp.load_der_ocsp_response(ocsp_response.public_bytes(x509.Encoding.DER))
    
    # Verify the signature with the root CA public key
    ocsp_resp.verify_signature(root_private_key.public_key())
    print("Signature verification successful!")
    
except Exception as e:
    print(f"Signature verification failed: {e}")
    import traceback
    traceback.print_exc()
