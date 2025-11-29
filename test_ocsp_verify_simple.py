#!/usr/bin/env python3
# This is a simple test to verify the new verify_signature method

import os
import base64
import datetime
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

# Load the OCSP response from test vectors
resp_path = os.path.join("tests", "x509", "ocsp", "resp-sha256.der")
with open(resp_path, "rb") as f:
    resp_bytes = f.read()

# Load the issuer certificate
issuer_path = os.path.join("tests", "x509", "letsencryptx3.pem")
with open(issuer_path, "rb") as f:
    issuer_cert = x509.load_pem_x509_certificate(f.read())

# Load the OCSP response
resp = x509.ocsp.load_der_ocsp_response(resp_bytes)

# Get the issuer public key
public_key = issuer_cert.public_key()

# Test the new verify_signature method
print("Testing OCSPResponse.verify_signature() method...")
try:
    resp.verify_signature(public_key)
    print("✓ Signature verification passed!")
except Exception as e:
    print(f"✗ Signature verification failed: {e}")
    import traceback
    traceback.print_exc()