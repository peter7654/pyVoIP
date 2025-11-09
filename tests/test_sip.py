from pyVoIP.SIP import SIPMessage
import pytest


@pytest.mark.parametrize(
    "packet,expected",
    [
        (
            b"""SIP/2.0 401 Unauthorized\r\nVia: SIP/2.0/UDP 0.0.0.0:5060;branch=z9hG4bK03150189fc65493a9d4e3a582;rport=5060;received=192.168.178.110\r\nFrom: "tarantulla" <sip:tarantulla@192.168.178.1>;tag=9338abd3\r\nTo: "tarantulla" <sip:tarantulla@192.168.178.1>;tag=950C00889AC0DB3B\r\nCall-ID: 6b86b273ff34fce19d6b804eff5a3f57@0.0.0.0:5060\r\nCSeq: 1 REGISTER\r\nWWW-Authenticate: Digest realm="fritz.box", nonce="78B29326485EAE52"\r\nUser-Agent: FRITZ!OS\r\nContent-Length: 0\r\n\r\n""",
            {"realm": "fritz.box", "nonce": "78B29326485EAE52"},
        ),
        (
            b"""SIP/2.0 401 Unauthorized\r\nVia: SIP/2.0/UDP 0.0.0.0:5060;branch=z9hG4bK03150189fc65493a9d4e3a582;rport=5060;received=192.168.178.110\r\nFrom: "tarantulla" <sip:tarantulla@192.168.178.1>;tag=9338abd3\r\nTo: "tarantulla" <sip:tarantulla@192.168.178.1>;tag=950C00889AC0DB3B\r\nCall-ID: 6b86b273ff34fce19d6b804eff5a3f57@0.0.0.0:5060\r\nCSeq: 1 REGISTER\r\nWWW-Authenticate: Digest algorithm=MD5,realm="local",nonce="111111:222222aaaaaa333333bbbbbb444444"\r\nUser-Agent: FRITZ!OS\r\nContent-Length: 0\r\n\r\n""",
            {
                "algorithm": "MD5",
                "realm": "local",
                "nonce": "111111:222222aaaaaa333333bbbbbb444444",
            },
        ),
        (
            b"""SIP/2.0 401 Unauthorized\r\nVia: SIP/2.0/UDP 0.0.0.0:5060;branch=z9hG4bK03150189fc65493a9d4e3a582;rport=5060;received=192.168.178.110\r\nFrom: "tarantulla" <sip:tarantulla@192.168.178.1>;tag=9338abd3\r\nTo: "tarantulla" <sip:tarantulla@192.168.178.1>;tag=950C00889AC0DB3B\r\nCall-ID: 6b86b273ff34fce19d6b804eff5a3f57@0.0.0.0:5060\r\nCSeq: 1 REGISTER\r\nWWW-Authenticate: Digest algorithm=MD5, realm="asterisk",nonce="45f77cee"\r\nUser-Agent: FRITZ!OS\r\nContent-Length: 0\r\n\r\n""",
            {
                "algorithm": "MD5",
                "realm": "asterisk",
                "nonce": "45f77cee",
            },
        ),
        (
            b"""SIP/2.0 401 Unauthorized\r\nVia: SIP/2.0/UDP 192.168.0.76:5060;rport=5060;received=192.168.0.76;branch=z9hG4bK92b19bf363d84d2ea95d18cd3\r\nCall-ID: 6b86b273ff34fce19d6b804eff5a3f57@192.168.0.76:5060\r\nFrom: "5555" <sip:5555@192.168.0.100>;tag=fb11549a\r\nTo: "5555" <sip:5555@192.168.0.100>;tag=z9hG4bK92b19bf363d84d2ea95d18cd3\r\nCSeq: 1 REGISTER\r\nWWW-Authenticate: Digest realm="asterisk",nonce="1664256201/30ff48bd45c78b935077262030d584bd",opaque="5f0937be1ccec4cf",algorithm=md5,qop="auth"\r\nServer: Asterisk PBX 18.2.0\r\nContent-Length:  0\r\n\r\n""",
            {
                "algorithm": "md5",
                "realm": "asterisk",
                "nonce": "1664256201/30ff48bd45c78b935077262030d584bd",
                "opaque": "5f0937be1ccec4cf",
                "qop": "auth",
            },
        ),
    ],
)
def test_sip_authentication(packet, expected):
    message = SIPMessage(packet)
    assert message.authentication == expected


@pytest.mark.parametrize(
    "packet,expected",
    [
        (
            b"""SIP/2.0 407 Proxy Authentication Required\r\nVia: SIP/2.0/UDP 192.168.1.100:5060;branch=z9hG4bK03150189fc65493a9d4e3a582;rport=5060;received=192.168.1.100\r\nFrom: "testuser" <sip:testuser@example.com>;tag=abc123\r\nTo: "testuser" <sip:testuser@example.com>;tag=xyz789\r\nCall-ID: test-call-id@192.168.1.100:5060\r\nCSeq: 1 REGISTER\r\nProxy-Authenticate: Digest realm="proxy.example.com", nonce="abcd1234efgh5678"\r\nServer: SIP Proxy\r\nContent-Length: 0\r\n\r\n""",
            {"realm": "proxy.example.com", "nonce": "abcd1234efgh5678"},
        ),
        (
            b"""SIP/2.0 407 Proxy Authentication Required\r\nVia: SIP/2.0/UDP 192.168.1.100:5060;branch=z9hG4bK03150189fc65493a9d4e3a582;rport=5060\r\nFrom: "user" <sip:user@domain.com>;tag=tag1\r\nTo: "user" <sip:user@domain.com>;tag=tag2\r\nCall-ID: call123@test\r\nCSeq: 1 INVITE\r\nProxy-Authenticate: Digest algorithm=MD5,realm="sip-proxy",nonce="9876543210abcdef"\r\nContent-Length: 0\r\n\r\n""",
            {
                "algorithm": "MD5",
                "realm": "sip-proxy",
                "nonce": "9876543210abcdef",
            },
        ),
        (
            b"""SIP/2.0 407 Proxy Authentication Required\r\nVia: SIP/2.0/UDP 10.0.0.5:5060;rport=5060;received=10.0.0.5;branch=z9hG4bKtest123\r\nCall-ID: proxy-test-call@10.0.0.5\r\nFrom: "alice" <sip:alice@proxy.net>;tag=alice123\r\nTo: "alice" <sip:alice@proxy.net>;tag=proxy456\r\nCSeq: 2 REGISTER\r\nProxy-Authenticate: Digest realm="proxy.net",nonce="nonce123456",opaque="opaque789",algorithm=md5,qop="auth"\r\nServer: ProxyServer v1.0\r\nContent-Length:  0\r\n\r\n""",
            {
                "algorithm": "md5",
                "realm": "proxy.net",
                "nonce": "nonce123456",
                "opaque": "opaque789",
                "qop": "auth",
            },
        ),
    ],
)
def test_sip_proxy_authentication(packet, expected):
    """Test parsing of 407 Proxy Authentication Required responses with Proxy-Authenticate header"""
    message = SIPMessage(packet)
    assert int(message.status) == 407
    assert message.authentication == expected
    assert "Proxy-Authenticate" in message.headers


def test_sip_proxy_authorization_parsing():
    """Test parsing of Proxy-Authorization header in SIP INVITE request"""
    # INVITE is in SIPCompatibleMethods, so it can be parsed
    packet = b"""INVITE sip:1234@domain.com SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bKinvite;rport\r\nFrom: "caller" <sip:caller@domain.com>;tag=caller1\r\nTo: <sip:1234@domain.com>\r\nCall-ID: invite-call-id\r\nCSeq: 1 INVITE\r\nProxy-Authorization: Digest username="caller",realm="proxy",nonce="xyz789",uri="sip:1234@domain.com",response="response123",algorithm=MD5\r\nContent-Type: application/sdp\r\nContent-Length: 0\r\n\r\n"""

    message = SIPMessage(packet)
    assert "Proxy-Authorization" in message.headers
    assert "username" in message.authentication
    assert "realm" in message.authentication
    assert "nonce" in message.authentication
    assert message.authentication["algorithm"] == "MD5"


def test_gen_register_with_proxy_auth():
    """Test that gen_register generates Proxy-Authorization header when use_proxy_auth=True"""
    from pyVoIP.SIP import SIPClient

    # Create a mock 407 response
    response_packet = b"""SIP/2.0 407 Proxy Authentication Required\r
Via: SIP/2.0/UDP 192.168.1.100:5060;branch=z9hG4bKtest;rport=5060\r
From: "testuser" <sip:testuser@example.com>;tag=abc123\r
To: "testuser" <sip:testuser@example.com>;tag=xyz789\r
Call-ID: test-call-id\r
CSeq: 1 REGISTER\r
Proxy-Authenticate: Digest realm="example.com", nonce="test-nonce-123"\r
Content-Length: 0\r
\r
"""

    response = SIPMessage(response_packet)

    # Create a minimal SIPClient for testing
    # We'll use unittest.mock to avoid needing a real socket
    from unittest.mock import MagicMock
    import socket

    mock_socket = MagicMock(spec=socket.socket)
    mock_phone = MagicMock()

    client = SIPClient(
        server="192.168.1.100",
        port=5060,
        username="testuser",
        password="testpass",
        phone=mock_phone,
        myIP="192.168.1.100",
        myPort=5060,
        callCallback=lambda x: None,
    )
    client.s = mock_socket
    client.out = mock_socket

    # Generate register with proxy auth
    reg_request = client.gen_register(response, use_proxy_auth=True)

    # Verify Proxy-Authorization header is present
    assert "Proxy-Authorization:" in reg_request
    assert "Authorization:" not in reg_request or reg_request.index("Proxy-Authorization:") < reg_request.index("Authorization:")
    assert 'username="testuser"' in reg_request
    assert 'realm="example.com"' in reg_request
    assert 'nonce="test-nonce-123"' in reg_request


def test_gen_register_without_proxy_auth():
    """Test that gen_register generates Authorization header when use_proxy_auth=False (default)"""
    from pyVoIP.SIP import SIPClient

    # Create a mock 401 response
    response_packet = b"""SIP/2.0 401 Unauthorized\r
Via: SIP/2.0/UDP 192.168.1.100:5060;branch=z9hG4bKtest;rport=5060\r
From: "testuser" <sip:testuser@example.com>;tag=abc123\r
To: "testuser" <sip:testuser@example.com>;tag=xyz789\r
Call-ID: test-call-id\r
CSeq: 1 REGISTER\r
WWW-Authenticate: Digest realm="example.com", nonce="test-nonce-456"\r
Content-Length: 0\r
\r
"""

    response = SIPMessage(response_packet)

    from unittest.mock import MagicMock
    import socket

    mock_socket = MagicMock(spec=socket.socket)
    mock_phone = MagicMock()

    client = SIPClient(
        server="192.168.1.100",
        port=5060,
        username="testuser",
        password="testpass",
        phone=mock_phone,
        myIP="192.168.1.100",
        myPort=5060,
        callCallback=lambda x: None,
    )
    client.s = mock_socket
    client.out = mock_socket

    # Generate register without proxy auth (default)
    reg_request = client.gen_register(response, use_proxy_auth=False)

    # Verify Authorization header is present (not Proxy-Authorization)
    assert "Authorization:" in reg_request
    # Make sure Proxy-Authorization is not before Authorization
    if "Proxy-Authorization:" in reg_request:
        assert reg_request.index("Authorization:") < reg_request.index("Proxy-Authorization:")
    assert 'username="testuser"' in reg_request
    assert 'realm="example.com"' in reg_request
    assert 'nonce="test-nonce-456"' in reg_request


def test_gen_authorization_with_custom_uri():
    """Test that gen_authorization accepts and uses custom URI parameter for INVITE"""
    from pyVoIP.SIP import SIPClient

    response_packet = b"""SIP/2.0 407 Proxy Authentication Required\r
Via: SIP/2.0/UDP 192.168.1.100:5060;branch=z9hG4bKtest;rport=5060\r
From: "testuser" <sip:testuser@example.com>;tag=abc123\r
To: <sip:1234@example.com>\r
Call-ID: invite-call-id\r
CSeq: 1 INVITE\r
Proxy-Authenticate: Digest realm="example.com", nonce="invite-nonce"\r
Content-Length: 0\r
\r
"""

    response = SIPMessage(response_packet)

    from unittest.mock import MagicMock
    import socket

    mock_socket = MagicMock(spec=socket.socket)
    mock_phone = MagicMock()

    client = SIPClient(
        server="192.168.1.100",
        port=5060,
        username="testuser",
        password="testpass",
        phone=mock_phone,
        myIP="192.168.1.100",
        myPort=5060,
        callCallback=lambda x: None,
    )
    client.s = mock_socket
    client.out = mock_socket

    # Generate authorization with custom URI
    custom_uri = "sip:1234@example.com"
    auth_hash_with_uri = client.gen_authorization(response, uri=custom_uri)

    # Generate authorization without custom URI (should use default)
    auth_hash_default = client.gen_authorization(response)

    # The hashes should be different because the URI is part of the calculation
    assert auth_hash_with_uri != auth_hash_default
    assert isinstance(auth_hash_with_uri, bytes)
    assert len(auth_hash_with_uri) == 32  # MD5 hash is 32 hex characters


