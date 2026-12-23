"""A synthetic RFC 3161 timestamp authority for the tests: generated keys, `openssl ts` signs.

Nothing here contacts a real authority. Its root is made up and trusted by no system.
"""

import shutil
import subprocess  # nosec B404 - runs the local openssl binary on generated files only
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from veltrix_cli.net import HttpResponse

OPENSSL = shutil.which("openssl")
CONFIG = """
[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
dir = {dir}
serial = $dir/serial
crypto_device = builtin
signer_cert = $dir/tsa.pem
certs = $dir/chain.pem
signer_key = $dir/tsa.key
signer_digest = sha256
default_policy = 1.2.3.4.1
digests = sha256, sha512
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
"""


def _name(common: str) -> x509.Name:
    return x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, common), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example TSA")]
    )


def _pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


class SyntheticTsa:
    """A root CA and a timestamping certificate it issued, in `folder`."""

    def __init__(self, folder: Path, name: str = "Example Root") -> None:
        folder.mkdir(parents=True, exist_ok=True)
        self.folder = folder
        now = datetime.now(UTC) - timedelta(days=1)
        root_key = ec.generate_private_key(ec.SECP256R1())
        self.root = (
            x509.CertificateBuilder()
            .subject_name(_name(name))
            .issuer_name(_name(name))
            .public_key(root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
            .add_extension(
                x509.SubjectAlternativeName([x509.UniformResourceIdentifier("https://tsa.example.org/root")]),
                critical=False,
            )
            .sign(root_key, hashes.SHA256())
        )
        tsa_key = ec.generate_private_key(ec.SECP256R1())
        self.leaf = (
            x509.CertificateBuilder()
            .subject_name(_name(f"{name} timestamping"))
            .issuer_name(self.root.subject)
            .public_key(tsa_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
            .sign(root_key, hashes.SHA256())
        )
        (folder / "tsa.key").write_bytes(
            tsa_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        (folder / "tsa.pem").write_bytes(_pem(self.leaf))
        (folder / "chain.pem").write_bytes(_pem(self.root))
        (folder / "root.pem").write_bytes(_pem(self.root))
        (folder / "serial").write_text("01\n")
        (folder / "ts.cnf").write_text(CONFIG.format(dir=folder))
        # A CMS SET OF must be sorted (DER): openssl writes the signer first, then the chain, so the
        # root is made longer than the signer's certificate to keep that order sorted.
        assert len(_pem(self.root)) > len(_pem(self.leaf))

    @property
    def root_pem(self) -> Path:
        return self.folder / "root.pem"

    def reply(self, query: bytes) -> bytes:
        assert OPENSSL is not None
        (self.folder / "query.tsq").write_bytes(query)
        subprocess.run(  # noqa: S603  # nosec B603 - fixed arguments, generated files
            [
                OPENSSL,
                "ts",
                "-reply",
                "-config",
                str(self.folder / "ts.cnf"),
                "-queryfile",
                str(self.folder / "query.tsq"),
                "-out",
                str(self.folder / "reply.tsr"),
            ],
            check=True,
            capture_output=True,
        )
        return (self.folder / "reply.tsr").read_bytes()


class FakePoster:
    """What the CLI's HTTP client looks like to the timestamp service, answered by a synthetic TSA."""

    def __init__(self, tsa: SyntheticTsa | None, *, status: int = 200, body: bytes | None = None) -> None:
        self.tsa, self.status, self.body = tsa, status, body
        self.sent: list[bytes] = []

    def post(self, url: str, body: bytes, *, content_type: str, accept: str, max_bytes: int = 100_000) -> HttpResponse:
        self.sent.append(body)
        reply = self.body if self.body is not None else (self.tsa.reply(body) if self.tsa else b"")
        return HttpResponse(url, self.status, None, reply, "application/timestamp-reply", ())

    def close(self) -> None:
        return None
