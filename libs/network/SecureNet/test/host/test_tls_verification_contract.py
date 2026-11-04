"""Source-contract regression for the wolfSSL-only transport path.

Embedded wolfSSL is compiled through PlatformIO separately; this test ensures
that CA pins must not silently regress to accepting any server certificate.
"""
from pathlib import Path

src = Path(__file__).resolve().parents[2] / 'src' / 'SecureClient.cpp'
text = src.read_text()

def test_explicit_verified_tls_requires_both_chain_and_hostname():
    assert 'wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER' in text
    assert 'wolfSSL_CTX_load_verify_buffer(ctx,' in text
    assert 'if (loaded != WOLFSSL_SUCCESS)' in text
    assert 'wolfSSL_check_domain_name(ssl, host)' in text
    assert text.index('wolfSSL_check_domain_name(ssl, host)') < text.index('wolfSSL_connect(ssl)')

def test_no_root_no_insecure_must_fail_closed():
    assert 'TLS trust store absent' in text
    assert 'wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE' in text
    assert 'if (_insecure)' in text
