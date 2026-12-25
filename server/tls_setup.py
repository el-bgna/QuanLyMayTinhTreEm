import datetime
import ipaddress
import shutil
import socket
import ssl
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

SERVER_DIR = Path(__file__).resolve().parent
CERT_DIR = SERVER_DIR / "certs"
CERT_PATH = CERT_DIR / "server_cert.pem"
KEY_PATH = CERT_DIR / "server_key.pem"
AGENT_CERT_PATH = SERVER_DIR.parent / "agent" / "server_cert.pem"


def local_addresses(extra: list[str]) -> list[str]:
    found = {"127.0.0.1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.add(info[4][0])
    except OSError:
        pass
    found.update(extra)
    return sorted(found)


def generate(cert_path: Path, key_path: Path, extra: list[str]) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OGK-Server")])
    now = datetime.datetime.now(datetime.timezone.utc)
    names = [x509.DNSName("localhost"), x509.DNSName(socket.gethostname() or "ogk-server")]
    for address in local_addresses(extra):
        names.append(x509.IPAddress(ipaddress.ip_address(address)))
    usage = x509.KeyUsage(
        digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
        key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False,
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
    )
    certificate = builder.sign(key, hashes.SHA256())
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))


def client_context(cert_path: Path = CERT_PATH) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.load_verify_locations(str(cert_path))
    return context


def main() -> None:
    ready: bool = CERT_PATH.exists() and KEY_PATH.exists()
    if not ready:
        generate(CERT_PATH, KEY_PATH, sys.argv[1:])
        print("Da tao chung chi moi: " + str(CERT_PATH))
    shutil.copyfile(CERT_PATH, AGENT_CERT_PATH)
    print("Chung chi cho agent: " + str(AGENT_CERT_PATH))


if __name__ == "__main__":
    main()
