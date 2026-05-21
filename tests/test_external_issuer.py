from __future__ import annotations

import os
import subprocess
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from acme_proxy.external_issuer import _write_openssl_csr_filter_wrapper


def _csr_pem(common_name: str | None, san_dns_names: list[str]) -> bytes:
    csr_key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder()
    subject = [] if common_name is None else [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    builder = builder.subject_name(x509.Name(subject))
    csr = builder.add_extension(
        x509.SubjectAlternativeName([x509.DNSName(name) for name in san_dns_names]),
        critical=False,
    ).sign(csr_key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM)


def _run_wrapper(wrapper_path: Path, csr_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["ACME_PROXY_REAL_OPENSSL"] = "openssl"
    env["ACME_PROXY_SIGNCSR_PATH"] = str(csr_path)
    return subprocess.run(
        [str(wrapper_path), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )


def test_openssl_csr_filter_wrapper_hides_duplicate_cn_san_from_acmesh_parser(tmp_path: Path) -> None:
    csr_path = tmp_path / "request.csr"
    wrapper_path = tmp_path / "openssl-filter.py"
    csr_path.write_bytes(_csr_pem("example.com", ["example.com", "www.example.com"]))
    _write_openssl_csr_filter_wrapper(wrapper_path)

    result = _run_wrapper(wrapper_path, csr_path, "req", "-noout", "-text", "-in", str(csr_path))

    dns_lines = [line.strip() for line in result.stdout.splitlines() if line.lstrip().startswith("DNS:")]
    assert "DNS:www.example.com" in ", ".join(dns_lines)
    assert "DNS:example.com" not in ", ".join(dns_lines)


def test_openssl_csr_filter_wrapper_synthesizes_subject_from_subjectless_san_only_csr(tmp_path: Path) -> None:
    csr_path = tmp_path / "request.csr"
    wrapper_path = tmp_path / "openssl-filter.py"
    csr_path.write_bytes(_csr_pem(None, ["example.com"]))
    _write_openssl_csr_filter_wrapper(wrapper_path)

    subject_result = _run_wrapper(wrapper_path, csr_path, "req", "-noout", "-in", str(csr_path), "-subject")
    assert "CN = example.com" in subject_result.stdout

    text_result = _run_wrapper(wrapper_path, csr_path, "req", "-noout", "-text", "-in", str(csr_path))
    assert "DNS:example.com" not in text_result.stdout


def test_openssl_csr_filter_wrapper_keeps_remaining_sans_after_synthesizing_subject(tmp_path: Path) -> None:
    csr_path = tmp_path / "request.csr"
    wrapper_path = tmp_path / "openssl-filter.py"
    csr_path.write_bytes(_csr_pem(None, ["example.com", "www.example.com"]))
    _write_openssl_csr_filter_wrapper(wrapper_path)

    subject_result = _run_wrapper(wrapper_path, csr_path, "req", "-noout", "-in", str(csr_path), "-subject")
    assert "CN = example.com" in subject_result.stdout

    text_result = _run_wrapper(wrapper_path, csr_path, "req", "-noout", "-text", "-in", str(csr_path))
    dns_lines = [line.strip() for line in text_result.stdout.splitlines() if line.lstrip().startswith("DNS:")]
    dns_text = ", ".join(dns_lines)
    assert "DNS:example.com" not in dns_text
    assert "DNS:www.example.com" in dns_text
