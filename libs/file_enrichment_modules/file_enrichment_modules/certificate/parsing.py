"""Parsing of untrusted certificates, keys and PKCS#12 files, with password attempts.

Everything here runs in a resource-limited worker process (see CertificateAnalyzer._analyze_certificate), so this
module must stay importable without the storage/database stack.
"""

import os
from datetime import UTC, datetime
from pathlib import Path

from common.log_safety import mask
from common.logger import get_logger
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from file_enrichment_modules.certificate.kdf_limits import check_kdf_limits

logger = get_logger(__name__)

# Certificates, keys and PFX files are a few KB; anything much larger is not worth reading into memory.
CERTIFICATE_MAX_FILE_SIZE = int(os.getenv("CERTIFICATE_MAX_FILE_SIZE", str(5 * 1024 * 1024)))
# Password attempts are skipped when a file asks for more KDF work than this. Typical values:
# OpenSSL 2048, Windows 2000-10000, cryptography's PKCS12 builder 20000-ish, OWASP PBKDF2-SHA256 600000.
CERTIFICATE_MAX_KDF_ITERATIONS = int(os.getenv("CERTIFICATE_MAX_KDF_ITERATIONS", "1000000"))
# scrypt N*r*p (OpenSSL's PKCS#8 default is N=16384, r=8, p=1 -> 131072)
CERTIFICATE_MAX_SCRYPT_WORK = int(os.getenv("CERTIFICATE_MAX_SCRYPT_WORK", str(2**20)))

# Common passwords to try for encrypted certificates/keys
COMMON_PASSWORDS = (
    "",
    "12345",
    "123456",
    "12345678",
    "123456789",
    "password",
    "password123",
    "qwerty123",
    "qwerty1",
    "secret",
    "123123",
)


# Extensions that only ever hold certificates, so failing to find one is worth reporting
CERTIFICATE_ONLY_EXTENSIONS = frozenset({".cer", ".crt", ".der", ".p7b", ".p7c"})

_PEM_CERTIFICATE_MARKERS = (b"-----BEGIN CERTIFICATE-----", b"-----BEGIN X509 CERTIFICATE-----")
_PEM_PKCS7_MARKERS = (b"-----BEGIN PKCS7-----", b"-----BEGIN CERTIFICATE CHAIN-----")


def load_certificates(data: bytes) -> tuple[list[x509.Certificate], str | None]:
    """Load every certificate in PEM (bundles included), DER or PKCS#7 data.

    Returns the certificates (duplicates removed, file order kept) and an error message when none were found.
    """
    certificates: list[x509.Certificate] = []
    errors: list[str] = []

    def attempt(label: str, loader) -> None:
        try:
            loaded = loader(data)
        except Exception as e:
            errors.append(f"{label}: {e}")
            return
        certificates.extend(loaded if isinstance(loaded, list) else [loaded])

    if any(marker in data for marker in _PEM_CERTIFICATE_MARKERS):
        attempt("PEM certificate parsing error", x509.load_pem_x509_certificates)
    if any(marker in data for marker in _PEM_PKCS7_MARKERS):
        attempt("PEM PKCS#7 parsing error", pkcs7.load_pem_pkcs7_certificates)
    if not certificates and data[:1] == b"\x30":  # DER SEQUENCE: a bare certificate or a PKCS#7 ContentInfo
        attempt("DER certificate parsing error", x509.load_der_x509_certificate)
        if not certificates:
            attempt("DER PKCS#7 parsing error", pkcs7.load_der_pkcs7_certificates)

    unique: list[x509.Certificate] = []
    for cert in certificates:
        if cert not in unique:
            unique.append(cert)

    if unique:
        return unique, None
    return [], "; ".join(errors) if errors else "No certificate found (not PEM, DER or PKCS#7)"


def try_decrypt_with_passwords(data: bytes, file_extension: str) -> dict:
    """Try to decrypt encrypted certificate/key with common passwords."""
    decrypt_results = {
        "is_encrypted": False,
        "password_found": None,
        "decryption_successful": False,
        "unsupported_algorithm": False,
        "error_details": None,
    }

    # First check if the file is encrypted at all by trying to load without password
    try:
        if file_extension in {".pfx", ".p12"}:
            # Try PKCS#12 without password first
            try:
                pkcs12.load_key_and_certificates(data, None)
                decrypt_results.update({"is_encrypted": False, "password_found": None, "decryption_successful": True})
                return decrypt_results
            except ValueError:
                # File is encrypted, continue with password attempts
                decrypt_results["is_encrypted"] = True
            except UnsupportedAlgorithm as e:
                # Legacy encryption algorithm detected
                decrypt_results["is_encrypted"] = True
                decrypt_results["unsupported_algorithm"] = True
                decrypt_results["error_details"] = f"Unsupported encryption algorithm: {str(e)}"
                logger.debug("Unsupported algorithm detected when checking encryption", error=mask(e))
        else:
            # Try PEM private key without password
            try:
                serialization.load_pem_private_key(data, None)
                decrypt_results.update({"is_encrypted": False, "password_found": None, "decryption_successful": True})
                return decrypt_results
            except (ValueError, TypeError):
                # May be encrypted or may not be a private key, continue checking
                pass
            except UnsupportedAlgorithm as e:
                decrypt_results["unsupported_algorithm"] = True
                decrypt_results["error_details"] = f"Unsupported encryption algorithm: {str(e)}"
                logger.debug("Unsupported algorithm detected", error=mask(e))
    except Exception as e:
        logger.debug(
            "Unexpected exception during initial decryption check",
            error_type=type(e).__name__,
            error=mask(e),
        )
        pass

    # Try with passwords if potentially encrypted
    for password in COMMON_PASSWORDS:
        try:
            password_bytes = password.encode("utf-8")

            # Try PKCS#12 (PFX/P12) format
            if file_extension in {".pfx", ".p12"}:
                try:
                    pkcs12.load_key_and_certificates(data, password_bytes)
                    decrypt_results.update(
                        {
                            "is_encrypted": True,
                            "password_found": password,
                            "decryption_successful": True,
                            "error_details": None,
                        }
                    )
                    logger.debug("Successfully decrypted PFX", password=mask(password))
                    return decrypt_results
                except ValueError as e:
                    # Wrong password or other value error
                    decrypt_results["is_encrypted"] = True
                    logger.debug("ValueError with PFX password", password=mask(password), error=mask(e))
                    continue
                except UnsupportedAlgorithm as e:
                    # Unsupported encryption algorithm - mark but continue trying
                    decrypt_results["is_encrypted"] = True
                    decrypt_results["unsupported_algorithm"] = True
                    if not decrypt_results["error_details"]:
                        decrypt_results["error_details"] = f"Unsupported encryption algorithm: {str(e)}"
                    logger.debug(
                        "UnsupportedAlgorithm with PFX password",
                        password=mask(password),
                        error=mask(e),
                    )
                    continue

            # Try encrypted private key
            try:
                serialization.load_pem_private_key(data, password_bytes)
                decrypt_results.update(
                    {
                        "is_encrypted": True,
                        "password_found": password,
                        "decryption_successful": True,
                        "error_details": None,
                    }
                )
                logger.debug("Successfully decrypted PEM private key", password=mask(password))
                return decrypt_results
            except ValueError as e:
                decrypt_results["is_encrypted"] = True
                logger.debug("ValueError with PEM key password", password=mask(password), error=mask(e))
                continue
            except UnsupportedAlgorithm as e:
                decrypt_results["unsupported_algorithm"] = True
                if not decrypt_results["error_details"]:
                    decrypt_results["error_details"] = f"Unsupported encryption algorithm: {str(e)}"
                logger.debug(
                    "UnsupportedAlgorithm with PEM key password",
                    password=mask(password),
                    error=mask(e),
                )
                continue

        except Exception as e:
            logger.debug(
                "Unexpected exception with password",
                password=mask(password),
                error_type=type(e).__name__,
                error=mask(e),
            )
            continue

    return decrypt_results


def parse_certificate_data(data: bytes, file_extension: str) -> dict:
    """Parse certificate data and extract metadata."""
    result = {"certificates": [], "private_keys": [], "public_keys": [], "errors": [], "encryption_info": {}}

    is_pkcs12 = file_extension in {".pfx", ".p12"}

    # The KDF parameters come from the file: refuse to derive keys when they ask for too much work
    kdf_check = check_kdf_limits(data, is_pkcs12, CERTIFICATE_MAX_KDF_ITERATIONS, CERTIFICATE_MAX_SCRYPT_WORK)
    if not kdf_check.allowed:
        logger.warning("Skipping certificate decryption", reason=kdf_check.reason)
        result["encryption_info"] = {
            "is_encrypted": True,
            "password_found": None,
            "decryption_successful": False,
            "unsupported_algorithm": False,
            "kdf_limit_exceeded": True,
            "error_details": kdf_check.reason,
        }
        result["errors"].append(f"Skipped decryption: {kdf_check.reason}")
        if is_pkcs12:
            return result
        decrypt_info = result["encryption_info"]
    else:
        # Try password decryption first
        decrypt_info = try_decrypt_with_passwords(data, file_extension)
        result["encryption_info"] = decrypt_info

    # Parse different certificate formats
    try:
        # Try PKCS#12 first (PFX/P12)
        if file_extension in {".pfx", ".p12"}:
            password = None
            if decrypt_info["decryption_successful"] and decrypt_info["password_found"] is not None:
                password = decrypt_info["password_found"].encode("utf-8")

            try:
                private_key, certificate, additional_certificates = pkcs12.load_key_and_certificates(data, password)

                if certificate:
                    result["certificates"].append(extract_certificate_info(certificate))

                if additional_certificates:
                    for cert in additional_certificates:
                        result["certificates"].append(extract_certificate_info(cert))

                if private_key:
                    result["private_keys"].append(extract_private_key_info(private_key))

            except Exception as e:
                result["errors"].append(f"PKCS#12 parsing error: {str(e)}")

        # Certificates: PEM bundles, DER, and PKCS#7 (.p7b/.p7c) in either encoding
        else:
            certificates, cert_error = load_certificates(data)
            for cert in certificates:
                result["certificates"].append(extract_certificate_info(cert))
            if cert_error and file_extension in CERTIFICATE_ONLY_EXTENSIONS:
                result["errors"].append(cert_error)

            # Try to load as private key
            password = None
            if decrypt_info["decryption_successful"] and decrypt_info["password_found"] is not None:
                password = decrypt_info["password_found"].encode("utf-8")

            try:
                if kdf_check.allowed:
                    private_key = serialization.load_pem_private_key(data, password)
                    result["private_keys"].append(extract_private_key_info(private_key))
            except Exception:
                pass

            # Try to load as public key
            try:
                public_key = serialization.load_pem_public_key(data)
                result["public_keys"].append(extract_public_key_info(public_key))
            except Exception:
                pass

    except Exception as e:
        result["errors"].append(f"General parsing error: {str(e)}")

    return result


def extract_certificate_info(cert: x509.Certificate) -> dict:
    """Extract detailed information from a certificate."""
    now = datetime.now(UTC)

    info = {
        "version": cert.version.value,
        "serial_number": str(cert.serial_number),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_valid_before": cert.not_valid_before_utc.isoformat(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
        "is_valid": cert.not_valid_before_utc <= now <= cert.not_valid_after_utc,
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "public_key_info": extract_public_key_info(cert.public_key()),
        "extensions": [],
    }

    # Extract extensions
    for ext in cert.extensions:
        ext_info = {"name": ext.oid._name, "critical": ext.critical, "value": str(ext.value)}

        # Special handling for Extended Key Usage
        if isinstance(ext.value, x509.ExtendedKeyUsage):
            eku_list = []
            for eku in ext.value:
                eku_list.append({"oid": eku.dotted_string, "name": eku._name})
            ext_info["extended_key_usages"] = eku_list

        # Special handling for Subject Alternative Names
        if isinstance(ext.value, x509.SubjectAlternativeName):
            san_list = []
            for san in ext.value:
                san_entry = {"type": type(san).__name__}

                if isinstance(san, x509.DNSName):
                    san_entry["value"] = san.value
                elif isinstance(san, x509.RFC822Name):
                    san_entry["value"] = san.value
                elif isinstance(san, x509.UniformResourceIdentifier):
                    san_entry["value"] = san.value
                elif isinstance(san, x509.IPAddress):
                    san_entry["value"] = str(san.value)
                elif isinstance(san, x509.DirectoryName):
                    san_entry["value"] = san.value.rfc4514_string()
                elif isinstance(san, x509.RegisteredID):
                    san_entry["value"] = san.value.dotted_string
                elif isinstance(san, x509.OtherName):
                    san_entry["type_id"] = san.type_id.dotted_string
                    # Handle UPN (User Principal Name) - OID 1.3.6.1.4.1.311.20.2.3
                    if san.type_id.dotted_string == "1.3.6.1.4.1.311.20.2.3":
                        san_entry["type"] = "UPN"
                        try:
                            # UPN is encoded as UTF8String in ASN.1 DER format
                            # The value includes the tag (0x0c for UTF8String) and length
                            # Skip the first 2 bytes (tag + length) to get the actual string
                            value_bytes = san.value
                            if len(value_bytes) >= 2 and value_bytes[0] == 0x0C:
                                # 0x0c is UTF8String tag, next byte is length
                                upn_value = value_bytes[2:].decode("utf-8")
                                san_entry["value"] = upn_value
                            else:
                                # Fallback: try to decode the whole thing
                                san_entry["value"] = value_bytes.decode("utf-8")
                        except Exception:
                            san_entry["value"] = san.value.hex()
                    else:
                        san_entry["value"] = san.value.hex()
                else:
                    san_entry["value"] = str(san)

                san_list.append(san_entry)

            ext_info["subject_alternative_names"] = san_list

        info["extensions"].append(ext_info)

    return info


def extract_private_key_info(private_key) -> dict:
    """Extract information from a private key."""
    key_type = type(private_key).__name__

    info = {"key_type": key_type, "key_size": getattr(private_key, "key_size", None)}

    # Add algorithm-specific information
    if hasattr(private_key, "curve"):
        info["curve"] = private_key.curve.name
    elif hasattr(private_key, "key_size"):
        info["key_size_bits"] = private_key.key_size

    return info


def extract_public_key_info(public_key) -> dict:
    """Extract information from a public key."""
    key_type = type(public_key).__name__

    info = {"key_type": key_type, "key_size": getattr(public_key, "key_size", None)}

    # Add algorithm-specific information
    if hasattr(public_key, "curve"):
        info["curve"] = public_key.curve.name
    elif hasattr(public_key, "key_size"):
        info["key_size_bits"] = public_key.key_size

    return info


def analyze_certificate_file(file_path: str, file_extension: str | None = None) -> dict | None:
    """
    Analyze a certificate file and return parsed data.

    Args:
        file_path: Path to the certificate file
        file_extension: Optional extension override (e.g., ".pfx"). If not provided,
                       extracted from file_path. Use this when the file_path is a
                       temp file that doesn't preserve the original extension.

    Returns:
        Dictionary containing parsed certificate data, or None if the file is too large
    """
    with open(file_path, "rb") as f:
        data = f.read(CERTIFICATE_MAX_FILE_SIZE + 1)
    if len(data) > CERTIFICATE_MAX_FILE_SIZE:
        logger.warning(
            "Skipping certificate analysis of oversized file",
            file_path=file_path,
            max_size=CERTIFICATE_MAX_FILE_SIZE,
        )
        return None

    if file_extension is None:
        file_extension = Path(file_path).suffix.lower()

    return parse_certificate_data(data, file_extension)
