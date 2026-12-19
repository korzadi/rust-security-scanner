"""Benign Python fixture with non-secret lookalikes."""

import os

ENDPOINT = "https://example.com/api/v2/status?verbose=true"
HEX_DIGEST = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
REPEATED = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
SHORT = "Xk9mQ2vR7pL4wT8"
README = "this is a harmless documentation sentence without credentials"

password = "changeme"
password = "correct horse battery staple"
api_key = os.environ["API_KEY"]
token = "abc"
secret = get_value()
private_key = settings.private_key
bearer = "Bearer <runtime-token-placeholder>"
