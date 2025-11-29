#!/usr/bin/env python3
# This script checks if the verify_signature method exists on OCSPResponse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
import datetime

# Create a dummy OCSP response builder to see what methods are available
builder = x509.ocsp.OCSPResponseBuilder()

# Check if the method exists on the builder class
print("Checking OCSPResponseBuilder methods...")
if hasattr(builder, 'verify_signature'):
    print("✓ OCSPResponseBuilder has verify_signature method")
else:
    print("✗ OCSPResponseBuilder does not have verify_signature method")

# Let's try to create a simple OCSP response to check
print("\nChecking OCSPResponse methods...")
# Create a dummy issuer certificate
issuer_key = ec.generate_private_key(ec.SECP256R1())
issuer_cert = x509.CertificateBuilder().subject_name(
    x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test Issuer")])
).issuer_name(
    x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test Issuer")])
).public_key(issuer_key.public_key()).serial_number(
    x509.random_serial_number()
).not_valid_before(
    datetime.datetime.utcnow()
).not_valid_after(
    datetime.datetime.utcnow() + datetime.timedelta(days=365)
).sign(issuer_key, hashes.SHA256())

# Create a dummy OCSP response
try:
    ocsp_resp = builder.build_unsuccessful(x509.ocsp.OCSPResponseStatus.SUCCESSFUL)
    print(f"✓ Created OCSPResponse object: {type(ocsp_resp)}")
    
    # Check if the method exists on the actual instance
    if hasattr(ocsp_resp, 'verify_signature'):
        print("✓ OCSPResponse instance has verify_signature method")
    else:
        print("✗ OCSPResponse instance does not have verify_signature method")
    
    # Print all methods available
    print("\nAvailable methods on OCSPResponse:")
    for attr in dir(ocsp_resp):
        if not attr.startswith('_') and callable(getattr(ocsp_resp, attr, None)):
            print(f"  - {attr}")
            
except Exception as e:
    print(f"Error creating OCSPResponse: {e}")
    import traceback
    traceback.print_exc()