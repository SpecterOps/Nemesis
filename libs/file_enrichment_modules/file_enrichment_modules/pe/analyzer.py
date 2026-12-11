# enrichment_modules/pe_analyzer/analzyer.py
import asyncio
import os
import re
import shutil
import signal
import struct
import sys
import tempfile
import zipfile
from glob import glob
from pathlib import Path
from typing import Any, ClassVar, cast
from uuid import UUID

import lief
import yara_x
from common.helpers import nesting_limit_reached
from common.logger import get_logger
from common.models import PDB_NAME_RE, EnrichmentResult
from common.settings import cached_settings
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.module_loader import EnrichmentModule
from file_enrichment_modules.settings import PeSettings

logger = get_logger(__name__)

# pydecipher decompiles with a pool of forked worker processes. Forking the multi-threaded enrichment service (gRPC,
# workflow worker) can leave that pool dead and the caller blocked forever, so it runs in a fresh interpreter instead,
# and is killed with its workers if it takes too long.
_settings = cached_settings(PeSettings)
PYDECIPHER_TIMEOUT_SECONDS = _settings.pydecipher_timeout_seconds
_PYDECIPHER_COMMAND = "import sys, pydecipher.main; pydecipher.main.run(sys.argv[1:])"


async def run_pydecipher(
    file_path: str,
    output_dir: str,
    timeout: float = PYDECIPHER_TIMEOUT_SECONDS,  # noqa: ASYNC109  # on expiry it also kills the process group
) -> None:
    """Unpack a Python-packed PE into output_dir in a separate process.

    Raises TimeoutError if it runs longer than timeout and RuntimeError if it fails.
    """
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        _PYDECIPHER_COMMAND,
        file_path,
        "-o",
        output_dir,
        stdout=asyncio.subprocess.DEVNULL,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,  # own process group, so its pool workers can be killed with it
    )
    try:
        _, stderr = await asyncio.wait_for(process.communicate(), timeout)
    finally:
        if process.returncode is None:  # timed out or cancelled
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await process.wait()
    if process.returncode != 0:
        tail = stderr.decode(errors="replace").strip()[-500:]
        raise RuntimeError(f"pydecipher exited with code {process.returncode}: {tail}")


_CLR_RUNTIME_HEADER = lief.PE.DataDirectory.TYPES.CLR_RUNTIME_HEADER
_RVA = lief.Binary.VA_TYPES.RVA


def _is_dotnet(binary) -> bool:
    """A PE is a .NET assembly when its CLR runtime header data directory is populated."""
    try:
        return binary.data_directory(_CLR_RUNTIME_HEADER).size > 0
    except Exception:
        return False


def _parse_dotnet(binary) -> dict[str, Any]:
    """Return the CLR runtime header location plus what can be read from the COR20 header and metadata root."""
    clr_dir = binary.data_directory(_CLR_RUNTIME_HEADER)
    dotnet: dict[str, Any] = {"header_size": clr_dir.size, "virtual_address": clr_dir.rva}
    try:
        # IMAGE_COR20_HEADER: cb, MajorRuntimeVersion, MinorRuntimeVersion, MetaData{rva,size}, Flags, EntryPointToken
        raw = bytes(binary.get_content_from_virtual_address(clr_dir.rva, min(clr_dir.size, 72), _RVA))
        if len(raw) < 24:
            return dotnet
        _, major, minor, metadata_rva, metadata_size, flags, entry_point = struct.unpack_from("<IHHIIII", raw)
        dotnet.update(
            {
                "runtime_version": f"{major}.{minor}",
                "flags": flags,
                "entry_point_token": entry_point,
                "metadata_virtual_address": metadata_rva,
                "metadata_size": metadata_size,
            }
        )

        # Metadata root: "BSJB" signature, then a length-prefixed version string such as "v4.0.30319"
        root = bytes(binary.get_content_from_virtual_address(metadata_rva, 16 + 256, _RVA))
        if root[:4] == b"BSJB" and len(root) >= 16:
            version_length = min(struct.unpack_from("<I", root, 12)[0], 255)
            version = root[16 : 16 + version_length].split(b"\x00", 1)[0]
            dotnet["metadata_version"] = version.decode("ascii", errors="replace")
    except Exception as e:
        logger.warning("Could not parse detailed .NET metadata", e=type(e).__name__)
    return dotnet


def _parse_exports(binary) -> dict[str, Any]:
    exports = binary.get_export()
    result: dict[str, Any] = {
        "name": exports.name,
        "export_flags": exports.export_flags,
        "timestamp": exports.timestamp,
        "major_version": exports.major_version,
        "minor_version": exports.minor_version,
        "ordinal_base": exports.ordinal_base,
        "entries": [],
    }
    for entry in exports.entries:
        try:
            result["entries"].append(
                {
                    "name": entry.name,
                    "ordinal": entry.ordinal,
                    "address": entry.address,
                    "is_extern": entry.is_extern,
                }
            )
        except Exception as e:
            logger.warning("Exception parsing export entry", e=type(e).__name__)
    return result


def _parse_tls(binary) -> dict[str, Any]:
    tls = binary.tls
    # addressof_raw_data is a (start, end) tuple of virtual addresses
    raw_data = tls.addressof_raw_data
    start, end = (raw_data[0], raw_data[1]) if raw_data else (None, None)
    return {
        "callbacks": list(tls.callbacks),
        "addressof_raw_data": {"start": start, "end": end},
        "addressof_index": tls.addressof_index,
        "addressof_callbacks": tls.addressof_callbacks,
        "sizeof_zero_fill": tls.sizeof_zero_fill,
        "characteristics": tls.characteristics,
    }


def _x509_time(value) -> str | None:
    """lief returns X.509 times as [year, month, day, hour, minute, second]."""
    try:
        year, month, day, hour, minute, second = value
        return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}Z"
    except Exception:
        return str(value) if value is not None else None


def _hex(value) -> str | None:
    return bytes(value).hex() if value is not None else None


def _parse_signature(signature) -> dict[str, Any]:
    content_info = signature.content_info
    signature_data: dict[str, Any] = {
        "version": signature.version,
        "digest_algorithm": str(signature.digest_algorithm),
        "digest": _hex(content_info.digest),
        "verification": str(signature.check()),
        "signers": [],
        "certificates": [],
    }
    for signer in signature.signers:
        cert = signer.cert
        signature_data["signers"].append(
            {
                "version": signer.version,
                "issuer": str(signer.issuer),
                "serial_number": _hex(signer.serial_number),
                "subject": str(cert.subject) if cert is not None else None,
                "digest_algorithm": str(signer.digest_algorithm),
                "encryption_algorithm": str(signer.encryption_algorithm),
            }
        )
    for cert in signature.certificates:
        signature_data["certificates"].append(
            {
                "version": cert.version,
                "serial_number": _hex(cert.serial_number),
                "issuer": str(cert.issuer),
                "subject": str(cert.subject),
                "valid_from": _x509_time(cert.valid_from),
                "valid_to": _x509_time(cert.valid_to),
                "signature_algorithm": str(cert.signature_algorithm),
            }
        )
    return signature_data


# # simpler but may have additional information we often don't care about
# def parse_pe_file(file_path: str) -> Dict[str, Any]:
#     try:
#         binary = lief.parse(file_path)
#         return json.loads(lief.to_json(binary))
#     except Exception as e:
#         logger.exception(message="Error in process()")
#         return None


def codeview_info(entry: Any) -> dict[str, Any] | None:
    """The PDB fingerprint of a CodeView (RSDS, PDB 7.0) debug entry, as symbol stores index it; None otherwise.

    Returns {guid, age, pdb_name, symbol_key}: `pdb_name` is the base name of the build path the linker recorded (a
    name only, never a path to open), and `symbol_key` is the store-relative SYMSRV path
    `<pdb_name>/<GUID><AGE>/<pdb_name>` (GUID as 32 uppercase hex digits, age in uppercase hex). `pdb_name` and
    `symbol_key` are None when the recorded name isn't a plain `*.pdb` file name.
    """
    if not isinstance(entry, lief.PE.CodeViewPDB) or entry.cv_signature != lief.PE.CodeView.SIGNATURES.PDB_70:
        return None
    guid = str(entry.guid).replace("-", "").upper()
    if len(guid) != 32 or any(c not in "0123456789ABCDEF" for c in guid):
        return None
    age = int(entry.age)
    recorded = str(entry.filename or "")
    pdb_name: str | None = re.split(r"[\\/]", recorded)[-1].strip() if recorded else None
    if not pdb_name or not PDB_NAME_RE.fullmatch(pdb_name):
        pdb_name = None
    return {
        "guid": guid,
        "age": age,
        "pdb_name": pdb_name,
        "symbol_key": f"{pdb_name}/{guid}{age:X}/{pdb_name}" if pdb_name else None,
    }


# more selective output but has some lingering issues
def parse_pe_file(file_path: str) -> dict[str, Any]:
    """
    Parse a PE file using LIEF and return detailed information as JSON.

    Args:
        file_path (str): Path to the PE file to analyze

    Returns:
        Dict[str, Any]: Dictionary containing parsed PE information

    Raises:
        lief.format_error: If the file is not a valid PE
        FileNotFoundError: If the file doesn't exist
        Exception: For other parsing errors
    """
    try:
        # Verify file exists
        if not Path(file_path).is_file():
            raise FileNotFoundError(f"File not found: {file_path}")

        # Parse the PE file
        # This module only receives PE files; lief.parse returns the format-specific Binary
        binary = cast("lief.PE.Binary | None", lief.parse(file_path))

        if binary is None:
            raise ValueError("Failed to parse PE file")

        # Initialize the result dictionary
        result = {
            "general_info": {},
            "headers": {},
            "sections": [],
            "imports": [],
            "exports": [],
            "tls": {},
            "resources": [],
            "debug": [],
            "signatures": [],
            "dotnet": {},
        }

        is_dotnet = _is_dotnet(binary)

        # General Information
        result["general_info"] = {
            "file_path": file_path,
            "file_size": Path(file_path).stat().st_size,
            "is_64": binary.header.machine == lief.PE.Header.MACHINE_TYPES.AMD64,
            "is_32": binary.header.machine == lief.PE.Header.MACHINE_TYPES.I386,
            "has_debug": binary.has_debug,
            "has_imports": binary.has_imports,
            "has_exports": binary.has_exports,
            "has_tls": binary.has_tls,
            "is_dotnet": is_dotnet,
            "has_resources": binary.has_resources,
            "has_signature": binary.has_signatures,
            "has_exceptions": binary.has_exceptions,
            "format": str(binary.format),
        }

        # Headers
        try:
            dos_header = binary.dos_header
            result["headers"]["dos_header"] = {
                "magic": dos_header.magic,
                "used_bytes_in_last_page": dos_header.used_bytes_in_last_page,
                "file_size_in_pages": dos_header.file_size_in_pages,
                "numberof_relocation": dos_header.numberof_relocation,
                "header_size_in_paragraphs": dos_header.header_size_in_paragraphs,
                "minimum_extra_paragraphs": dos_header.minimum_extra_paragraphs,
                "maximum_extra_paragraphs": dos_header.maximum_extra_paragraphs,
                "initial_relative_ss": dos_header.initial_relative_ss,
                "initial_sp": dos_header.initial_sp,
                "checksum": dos_header.checksum,
                "initial_ip": dos_header.initial_ip,
                "initial_relative_cs": dos_header.initial_relative_cs,
                "addressof_relocation_table": dos_header.addressof_relocation_table,
                "overlay_number": dos_header.overlay_number,
                "oem_id": dos_header.oem_id,
                "oem_info": dos_header.oem_info,
                "addressof_new_exeheader": dos_header.addressof_new_exeheader,
            }
        except Exception as e:
            logger.warning("Exception parsing dos_header", e=type(e).__name__)

        try:
            header = binary.header
            result["headers"]["file_header"] = {
                "machine": str(header.machine),
                "numberof_sections": header.numberof_sections,
                "time_date_stamps": header.time_date_stamps,
                "pointerto_symbol_table": header.pointerto_symbol_table,
                "numberof_symbols": header.numberof_symbols,
                "sizeof_optional_header": header.sizeof_optional_header,
                "characteristics": [str(c) for c in header.characteristics_list],
            }
        except Exception as e:
            logger.warning("Exception parsing file_header", e=type(e).__name__)

        try:
            optional_header = binary.optional_header
            result["headers"]["optional_header"] = {
                "magic": str(optional_header.magic),
                "major_linker_version": optional_header.major_linker_version,
                "minor_linker_version": optional_header.minor_linker_version,
                "sizeof_code": optional_header.sizeof_code,
                "sizeof_initialized_data": optional_header.sizeof_initialized_data,
                "sizeof_uninitialized_data": optional_header.sizeof_uninitialized_data,
                "addressof_entrypoint": optional_header.addressof_entrypoint,
                "baseof_code": optional_header.baseof_code,
                "imagebase": optional_header.imagebase,
                "section_alignment": optional_header.section_alignment,
                "file_alignment": optional_header.file_alignment,
                "major_operating_system_version": optional_header.major_operating_system_version,
                "minor_operating_system_version": optional_header.minor_operating_system_version,
                "major_image_version": optional_header.major_image_version,
                "minor_image_version": optional_header.minor_image_version,
                "major_subsystem_version": optional_header.major_subsystem_version,
                "minor_subsystem_version": optional_header.minor_subsystem_version,
                "win32_version_value": optional_header.win32_version_value,
                "sizeof_image": optional_header.sizeof_image,
                "sizeof_headers": optional_header.sizeof_headers,
                "checksum": optional_header.checksum,
                "subsystem": str(optional_header.subsystem),
                "dll_characteristics": [str(c) for c in optional_header.dll_characteristics_lists],
                "sizeof_stack_reserve": optional_header.sizeof_stack_reserve,
                "sizeof_stack_commit": optional_header.sizeof_stack_commit,
                "sizeof_heap_reserve": optional_header.sizeof_heap_reserve,
                "sizeof_heap_commit": optional_header.sizeof_heap_commit,
                "loader_flags": optional_header.loader_flags,
                "numberof_rva_and_size": optional_header.numberof_rva_and_size,
            }
        except Exception as e:
            logger.warning("Exception parsing optional_header", e=type(e).__name__)

        # Sections
        for section in binary.sections:
            try:
                section_data = {
                    "name": section.name,
                    "virtual_address": section.virtual_address,
                    "virtual_size": section.virtual_size,
                    "size": section.size,
                    "offset": section.offset,
                    "characteristics": [str(c) for c in section.characteristics_lists],
                    "entropy": section.entropy,
                }
                result["sections"].append(section_data)
            except Exception as e:
                logger.warning("Exception parsing section", section_name=section.name, e=type(e).__name__)

        # Imports
        if binary.has_imports:
            for import_entry in binary.imports:
                try:
                    import_data = {"name": import_entry.name, "entries": []}
                    for function in import_entry.entries:
                        function_data = {
                            "name": function.name if function.name else None,
                            "hint": function.hint,
                            "iat_address": function.iat_address,
                            "data": function.data,
                        }
                        import_data["entries"].append(function_data)
                    result["imports"].append(import_data)
                except Exception as e:
                    logger.warning("Exception parsing import", import_name=import_entry.name, e=type(e).__name__)

        # Exports
        if binary.has_exports:
            try:
                result["exports"] = _parse_exports(binary)
            except Exception as e:
                logger.warning("Exception parsing exports", e=type(e).__name__)

        # TLS
        if binary.has_tls:
            try:
                result["tls"] = _parse_tls(binary)
            except Exception as e:
                logger.warning("Exception parsing tls", e=type(e).__name__)

        # Resources
        if binary.has_resources:
            for resource_type in binary.resources.childs:
                for resource_id in resource_type.childs:
                    for resource_lang in resource_id.childs:
                        if not isinstance(resource_lang, lief.PE.ResourceData):
                            continue
                        try:
                            resource_data = {
                                "type": str(resource_type.id),
                                "id": resource_id.id,
                                "language": resource_lang.id,
                                "size": resource_lang.content.nbytes,
                            }
                            result["resources"].append(resource_data)
                        except Exception as e:
                            logger.warning("Exception parsing resource", e=type(e).__name__)

        # Debug
        if binary.has_debug:
            try:
                for entry in binary.debug:
                    debug_data = {
                        "characteristics": entry.characteristics,
                        "timestamp": entry.timestamp,
                        "major_version": entry.major_version,
                        "minor_version": entry.minor_version,
                        "type": str(entry.type),
                        "sizeof_data": entry.sizeof_data,
                        "addressof_rawdata ": entry.addressof_rawdata,
                        "pointerto_rawdata ": entry.pointerto_rawdata,
                    }
                    codeview = codeview_info(entry)
                    if codeview is not None:
                        debug_data["codeview"] = codeview
                        # The first PDB 7.0 record names the PDB that symbol stores index this image by
                        result.setdefault("codeview", codeview)
                    result["debug"].append(debug_data)
            except Exception as e:
                logger.warning("Exception parsing debug", e=type(e).__name__)

        # .NET metadata
        if is_dotnet:
            try:
                result["dotnet"] = _parse_dotnet(binary)
            except Exception as e:
                logger.warning("Exception parsing .NET metadata", e=type(e).__name__)

        # Signatures
        if binary.has_signatures:
            try:
                # Checks every signature and that the signed digest matches the file's authentihash
                result["general_info"]["signature_verification"] = str(binary.verify_signature())
            except Exception as e:
                logger.warning("Exception verifying signatures", e=type(e).__name__)

            for signature in binary.signatures:
                try:
                    result["signatures"].append(_parse_signature(signature))
                except Exception as e:
                    logger.warning("Exception parsing signature", e=type(e).__name__)

        return result

    except Exception as e:
        logger.exception(message="Error parsing PE file")
        return {"error": str(e)}


class PEAnalyzer(EnrichmentModule):
    name: str = "pe_analyzer"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        # the workflows this module should automatically run in
        self.workflows = ["default"]

        self.yara_rule = yara_x.compile("""
import "pe"

rule is_pe
{
    condition:
        pe.is_pe
}
        """)

        self.python_packed_rule = yara_x.compile(r"""
import "pe"
import "hash"

rule python_packed_executable
{
    meta:
        description = "Identifies executable converted using PyInstaller or py2exe"
        reference_pyinstaller = "https://bluecordsecurity.io/compiled-python-malware-analysis"
        reference_py2exe = "https://blog.nviso.eu/2017/01/26/detecting-py2exe-executables-yara-rule/"
        category = "INFO"

    strings:
        // PyInstaller indicators
        $pyinst1 = "pyi-windows-manifest-filename" ascii wide
        $pyinst2 = "pyi-runtime-tmpdir" ascii wide
        $pyinst3 = "PyInstaller: " ascii wide
        $pyinst4 = "_MEIPASS" ascii
        $pyinst5 = "Cannot open PyInstaller archive" ascii
        $pyinst6 = "pyiboot" ascii
        $pyinst7 = "PYZ-00.pyz" ascii
        $pyinst8 = "base_library.zip" ascii

        // PyInstaller CArchive magic bytes (MEI\x0c\r\n\x0b\x0c)
        $pyinst_magic = { 4D 45 49 0C 0D 0A 0B 0C }

        // py2exe indicators (string-based fallback)
        $py2exe1 = "PY2EXE_VERBOSE" ascii
        $py2exe2 = "py2exe" ascii nocase
        $py2exe3 = "PYTHONSCRIPT" ascii wide
        $py2exe4 = "pythondll" ascii
        $py2exe5 = "boot_common.py" ascii

    condition:
        uint16(0) == 0x5A4D and (
            // PyInstaller detection
            any of ($pyinst*) or

            // py2exe detection via PYTHONSCRIPT resource type
            (pe.number_of_resources > 0 and
             for any i in (0..pe.number_of_resources-1) : (
                pe.resources[i].type_string == "P\x00Y\x00T\x00H\x00O\x00N\x00S\x00C\x00R\x00I\x00P\x00T\x00"
             )) or

            // py2exe string-based detection fallback
            any of ($py2exe*) or

            // PyInstaller default icon hash check
            (pe.number_of_resources > 0 and
             for any i in (0..pe.number_of_resources-1) : (
                pe.resources[i].type == pe.RESOURCE_TYPE_ICON and
                hash.md5(pe.resources[i].offset, pe.resources[i].length) == "20d36c0a435caad0ae75d3e5f474650c"
             ))
        )
}
        """)

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Uses a Yara run to determine if this module should run."""
        # Get the current file_enriched from the database backend
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # download a max of 1000 bytes
        num_bytes = file_enriched.size if file_enriched.size < 1000 else 1000

        if file_path:
            # Use provided file path - read only the needed bytes
            with open(file_path, "rb") as f:
                file_bytes = f.read(num_bytes)
        else:
            # Fallback to downloading the file itself
            file_bytes = await self.storage.download_bytes(
                file_enriched.object_id, length=num_bytes, project_id=file_enriched.project_id
            )

        should_run = len(self.yara_rule.scan(file_bytes).matching_rules) > 0
        return should_run

    def _analyze_pe(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze PE file and generate enrichment result.

        Args:
            file_path: Path to the PE file to analyze
            file_enriched: File enrichment data

        Returns:
            EnrichmentResult or None if analysis fails
        """
        try:
            enrichment_result = EnrichmentResult(module_name=self.name)
            enrichment_result.results = parse_pe_file(file_path)
            return enrichment_result
        except Exception:
            logger.exception("Error analyzing PE file", object_id=file_enriched.object_id)
            return None

    def _is_python_packed(self, file_bytes: bytes) -> bool:
        """Check if PE is packed with PyInstaller or py2exe."""
        matches = self.python_packed_rule.scan(file_bytes).matching_rules
        return len(matches) > 0

    async def _unpack_python_pe(self, file_path: str) -> tuple[str | None, list[str], str | None]:
        """Run pydecipher to unpack a Python-packed PE.

        Returns:
            Tuple of (log_file_path, list of .py file paths, output_dir) or (None, [], None) on failure.
            Note: Caller is responsible for cleaning up output_dir.
        """
        output_dir = tempfile.mkdtemp(prefix="pydecipher_")
        try:
            await run_pydecipher(file_path, output_dir)

            # Find log file (log_*.txt)
            log_files = glob(os.path.join(output_dir, "log_*.txt"))
            log_file = log_files[0] if log_files else None

            # Find .py files - check both possible output directories:
            # - overlay_data_output/ for PyInstaller
            # - pythonscript_output/ for py2exe
            py_files = []
            for subdir_name in ["overlay_data_output", "pythonscript_output"]:
                subdir_path = os.path.join(output_dir, subdir_name)
                if os.path.isdir(subdir_path):
                    py_files.extend(glob(os.path.join(subdir_path, "*.py")))

            return log_file, py_files, output_dir

        except Exception as e:
            logger.warning("pydecipher failed to unpack file", error=type(e).__name__)
            shutil.rmtree(output_dir, ignore_errors=True)
            return None, [], None
        except BaseException:  # cancelled: the process is already gone
            shutil.rmtree(output_dir, ignore_errors=True)
            raise

    def _create_unpacked_zip(self, log_file: str | None, py_files: list[str]) -> str | None:
        """Create a zip file containing the log and .py files.

        Returns:
            Path to the created zip file, or None if nothing to zip.
        """
        if not log_file and not py_files:
            return None

        fd, zip_path = tempfile.mkstemp(suffix=".zip", prefix="UnpackedPython_")
        os.close(fd)
        try:
            with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
                if log_file and os.path.exists(log_file):
                    zf.write(log_file, os.path.basename(log_file))
                for py_file in py_files:
                    if os.path.exists(py_file):
                        zf.write(py_file, os.path.basename(py_file))
            return zip_path
        except Exception as e:
            logger.warning("Failed to create unpacked zip", error=type(e).__name__)
            if os.path.exists(zip_path):
                os.unlink(zip_path)
            return None

    async def _try_python_unpack(
        self, file_path: str, file_enriched, enrichment_result: EnrichmentResult | None
    ) -> EnrichmentResult | None:
        """Attempt to unpack Python-packed PE and add transform if successful."""
        import json

        from common.models import File, Transform
        from common.queues import FILES_NEW_FILE_TOPIC, FILES_PUBSUB
        from dapr.aio.clients import DaprClient

        if enrichment_result is None:
            return None

        output_dir = None
        zip_path = None

        try:
            # Read up to 1MB for YARA scan
            scan_size = min(file_enriched.size, 1024 * 1024)
            with open(file_path, "rb") as f:
                file_bytes = f.read(scan_size)

            if not self._is_python_packed(file_bytes):
                return enrichment_result

            logger.info("Detected Python-packed PE, attempting to unpack", object_id=file_enriched.object_id)

            log_file, py_files, output_dir = await self._unpack_python_pe(file_path)

            if not log_file and not py_files:
                logger.info("pydecipher produced no output files")
                return enrichment_result

            zip_path = self._create_unpacked_zip(log_file, py_files)
            if not zip_path:
                return enrichment_result

            # Upload zip to storage
            zip_object_id = await self.storage.upload_file(zip_path, project_id=file_enriched.project_id)

            # Create transform
            transform = Transform(
                type="UnpackedPython",
                object_id=zip_object_id,
                metadata={
                    "file_name": "UnpackedPython.zip",
                    "offer_as_download": True,
                    "display_title": "Unpacked Python Source",
                },
            )
            enrichment_result.transforms.append(transform)

            if nesting_limit_reached(file_enriched.nesting_level):
                logger.warning(
                    "PE is nested too deeply, not publishing its unpacked Python",
                    object_id=file_enriched.object_id,
                    nesting_level=file_enriched.nesting_level,
                )
                return enrichment_result

            # Publish the unpacked file as a new file message so it gets tracked in the database
            file_message = File(
                object_id=zip_object_id,
                agent_id=file_enriched.agent_id,
                source=file_enriched.source,
                project_id=file_enriched.project_id,
                timestamp=file_enriched.timestamp,
                path=f"{file_enriched.path}/UnpackedPython.zip",
                originating_object_id=file_enriched.object_id,
                nesting_level=(file_enriched.nesting_level or 0) + 1,
            )

            async with DaprClient() as dapr_client:
                data = json.dumps(file_message.model_dump(exclude_unset=True, mode="json"))
                await dapr_client.publish_event(
                    pubsub_name=FILES_PUBSUB,
                    topic_name=FILES_NEW_FILE_TOPIC,
                    data=data,
                    data_content_type="application/json",
                )

            logger.info(
                "Created UnpackedPython transform and published file",
                py_file_count=len(py_files),
                zip_object_id=str(zip_object_id),
                originating_object_id=file_enriched.object_id,
            )

            return enrichment_result

        except Exception as e:
            logger.warning("Error during Python unpack attempt", error=type(e).__name__)
            return enrichment_result

        finally:
            # Cleanup temp files
            if zip_path and os.path.exists(zip_path):
                os.unlink(zip_path)
            if output_dir:
                shutil.rmtree(output_dir, ignore_errors=True)

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process file using.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file

        Returns:
            EnrichmentResult or None if processing fails
        """
        try:
            # Get the current file_enriched from the database backend
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            # Use provided file_path if available, otherwise download
            if file_path:
                result = self._analyze_pe(file_path, file_enriched)
                # Check for Python packing and unpack
                result = await self._try_python_unpack(file_path, file_enriched, result)
                return result
            else:
                async with self.storage.download(file_enriched.object_id, project_id=file_enriched.project_id) as file:
                    result = self._analyze_pe(file.name, file_enriched)
                    # Check for Python packing and unpack
                    result = await self._try_python_unpack(file.name, file_enriched, result)
                    return result

        except Exception:
            logger.exception(message="Error in PE file analysis", file_object_id=object_id)
            return None


def create_enrichment_module() -> EnrichmentModule:
    return PEAnalyzer()
