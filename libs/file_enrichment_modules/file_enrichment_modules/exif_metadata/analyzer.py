# enrichment_modules/exif_metadata/analyzer.py
import tempfile
import textwrap
from typing import ClassVar
from uuid import UUID

import yaml
from common.logger import get_logger
from common.models import EnrichmentResult, Transform
from common.state_helpers import get_file_enriched_async
from common.storage import StorageMinio
from file_enrichment_modules.module_loader import EnrichmentModule
from PIL import Image
from PIL.ExifTags import GPSTAGS, TAGS

logger = get_logger(__name__)

# Supported file extensions
SUPPORTED_EXTENSIONS = {
    ".jpg",
    ".jpeg",  # JPEG
    ".tif",
    ".tiff",  # TIFF
    ".cr2",
    ".cr3",  # Canon RAW
    ".nef",  # Nikon RAW
    ".arw",  # Sony RAW
    ".dng",  # Adobe Digital Negative
}


def convert_gps_to_degrees(value):
    """Convert GPS coordinates to decimal degrees."""
    try:
        d, m, s = value
        return float(d) + float(m) / 60.0 + float(s) / 3600.0
    except (TypeError, ValueError, ZeroDivisionError):
        return None


def _altitude_ref_is_below_sea_level(ref) -> bool:
    """GPSAltitudeRef is a BYTE where 1 means below sea level.

    Pillow returns it as a one-byte bytes object (or an int); extract_exif_data
    normalises it to an int, but accept the raw and string forms too.
    """
    if isinstance(ref, (bytes, bytearray)):
        return len(ref) > 0 and ref[0] == 1
    if isinstance(ref, str):
        return ref in ("\x01", "1")
    if isinstance(ref, (list, tuple)):
        return len(ref) > 0 and _altitude_ref_is_below_sea_level(ref[0])
    try:
        return int(ref) == 1
    except (TypeError, ValueError):
        return False


def extract_gps_info(exif_data):
    """Extract and convert GPS information from EXIF data."""
    gps_info = {}

    if "GPSInfo" not in exif_data:
        return gps_info

    gps_data = exif_data["GPSInfo"]

    # Extract GPS coordinates
    gps_latitude = gps_data.get("GPSLatitude")
    gps_latitude_ref = gps_data.get("GPSLatitudeRef")
    gps_longitude = gps_data.get("GPSLongitude")
    gps_longitude_ref = gps_data.get("GPSLongitudeRef")

    if gps_latitude and gps_latitude_ref and gps_longitude and gps_longitude_ref:
        lat = convert_gps_to_degrees(gps_latitude)
        lon = convert_gps_to_degrees(gps_longitude)

        if lat is not None and lon is not None:
            # Apply direction references
            if gps_latitude_ref == "S":
                lat = -lat
            if gps_longitude_ref == "W":
                lon = -lon

            gps_info["Latitude"] = lat
            gps_info["Longitude"] = lon
            gps_info["Coordinates"] = f"{lat}, {lon}"
            gps_info["Maps URL"] = f"https://www.google.com/maps?q={lat},{lon}"

    # Extract altitude
    gps_altitude = gps_data.get("GPSAltitude")
    gps_altitude_ref = gps_data.get("GPSAltitudeRef", 0)
    if gps_altitude is not None:
        try:
            altitude = float(gps_altitude)
        except (TypeError, ValueError):
            altitude = None
        if altitude is not None:
            if _altitude_ref_is_below_sea_level(gps_altitude_ref):
                altitude = -altitude
            gps_info["Altitude"] = f"{altitude}m"

    # Extract timestamp
    gps_datestamp = gps_data.get("GPSDateStamp")
    gps_timestamp = gps_data.get("GPSTimeStamp")
    if gps_datestamp and gps_timestamp:
        try:
            h, m, s = gps_timestamp
            gps_info["Timestamp"] = f"{gps_datestamp} {int(h):02d}:{int(m):02d}:{int(s):02d} UTC"
        except (TypeError, ValueError):
            pass

    return gps_info


def convert_exif_value(value):
    """Convert EXIF values to JSON-serializable types."""
    # Handle PIL-specific types first
    if hasattr(value, "__class__") and "IFDRational" in value.__class__.__name__:
        # IFDRational is a fraction type - convert to float
        try:
            return float(value)
        except Exception:
            return str(value)
    elif isinstance(value, bytes):
        try:
            return value.decode("utf-8", errors="ignore")
        except Exception:
            return str(value)
    elif isinstance(value, (tuple, list)):
        return [convert_exif_value(v) for v in value]
    elif isinstance(value, dict):
        return {k: convert_exif_value(v) for k, v in value.items()}
    elif isinstance(value, (int, float, str, bool, type(None))):
        return value
    elif hasattr(value, "__dict__"):
        return str(value)
    return value


# Exif character-code prefixes for UserComment (Exif 2.3, section 4.6.5)
_USER_COMMENT_CODES = {
    b"ASCII\x00\x00\x00": "ascii",
    b"UNICODE\x00": "utf-16",
    b"JIS\x00\x00\x00\x00\x00": "shift_jis",
    b"\x00" * 8: "utf-8",
}

EXIF_IFD_POINTER = 0x8769
GPS_IFD_POINTER = 0x8825


def decode_user_comment(value):
    """Decode an Exif UserComment, honouring its 8-byte character-code prefix."""
    if not isinstance(value, (bytes, bytearray)) or len(value) < 8:
        return convert_exif_value(value)
    codec = _USER_COMMENT_CODES.get(bytes(value[:8]))
    if codec is None:
        return convert_exif_value(value)
    body = bytes(value[8:])
    if codec == "utf-16":
        # Byte order follows the TIFF header; try a BOM, then both orders.
        codec = "utf-16" if body[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-16-le"
    return body.decode(codec, errors="replace").rstrip("\x00 ")


def _merge_ifd(exif_dict, ifd):
    for tag_id, value in ifd.items():
        tag_name = TAGS.get(tag_id, tag_id)
        if tag_name == "UserComment":
            exif_dict[tag_name] = decode_user_comment(value)
        else:
            exif_dict[tag_name] = convert_exif_value(value)


def extract_exif_data(image):
    """Extract EXIF data from PIL Image object."""
    exif_dict = {}

    try:
        exif_data = image.getexif()

        if not exif_data:
            return exif_dict

        # IFD0 tags. getexif() only returns IFD0; the Exif and GPS sub-IFDs are
        # only present as pointer tags and must be read with get_ifd().
        _merge_ifd(exif_dict, exif_data)

        # Exif sub-IFD: DateTimeOriginal, ExposureTime, FNumber, ISO, LensModel, ...
        if EXIF_IFD_POINTER in exif_data:
            exif_ifd = exif_data.get_ifd(EXIF_IFD_POINTER)
            _merge_ifd(exif_dict, exif_ifd)
            exif_dict.pop("ExifOffset", None)
            exif_dict.pop("ExifInteroperabilityOffset", None)

        # Extract GPS info if present
        if GPS_IFD_POINTER in exif_data:
            gps_data = {}
            gps_raw = exif_data.get_ifd(GPS_IFD_POINTER)

            for tag_id, value in gps_raw.items():
                tag_name = GPSTAGS.get(tag_id, tag_id)
                if tag_name == "GPSAltitudeRef" and isinstance(value, (bytes, bytearray)) and len(value) == 1:
                    # BYTE tag: keep it numeric (0 = above, 1 = below sea level)
                    gps_data[tag_name] = value[0]
                else:
                    gps_data[tag_name] = convert_exif_value(value)

            exif_dict["GPSInfo"] = gps_data

    except Exception as e:
        logger.warning(f"Error extracting EXIF data: {type(e).__name__}")

    return exif_dict


def format_exif_display(exif_data):
    """Format EXIF data for human-readable display."""
    if not exif_data:
        return "No EXIF data found in image."

    display_dict = {}

    # Camera Information
    camera_info = {}
    for key in ["Make", "Model", "Software", "LensModel", "LensMake"]:
        if key in exif_data:
            camera_info[key] = exif_data[key]
    if camera_info:
        display_dict["Camera Information"] = camera_info

    # Image Settings
    image_settings = {}
    for key in [
        "ExposureTime",
        "FNumber",
        "ISO",
        "ISOSpeedRatings",
        "FocalLength",
        "Flash",
        "WhiteBalance",
        "ExposureProgram",
        "MeteringMode",
        "ExposureBiasValue",
    ]:
        if key in exif_data:
            image_settings[key] = exif_data[key]
    if image_settings:
        display_dict["Image Settings"] = image_settings

    # Date and Time
    datetime_info = {}
    for key in [
        "DateTime",
        "DateTimeOriginal",
        "DateTimeDigitized",
        "OffsetTime",
        "OffsetTimeOriginal",
        "OffsetTimeDigitized",
    ]:
        if key in exif_data:
            datetime_info[key] = exif_data[key]
    if datetime_info:
        display_dict["Date and Time"] = datetime_info

    # GPS Information
    gps_info = extract_gps_info(exif_data)
    if gps_info:
        display_dict["GPS Information"] = gps_info

    # Image Dimensions
    image_dims = {}
    for key in [
        "ImageWidth",
        "ImageLength",
        "ExifImageWidth",
        "ExifImageHeight",
        "Orientation",
        "ResolutionUnit",
        "XResolution",
        "YResolution",
    ]:
        if key in exif_data:
            image_dims[key] = exif_data[key]
    if image_dims:
        display_dict["Image Dimensions"] = image_dims

    # Other Information
    other_info = {}
    for key in ["Artist", "Copyright", "ImageDescription", "UserComment"]:
        if key in exif_data:
            other_info[key] = exif_data[key]
    if other_info:
        display_dict["Other Information"] = other_info

    # Convert to YAML for nice formatting
    yaml_output = yaml.dump(display_dict, indent=3, sort_keys=False, width=132, allow_unicode=True)
    return textwrap.indent(yaml_output, "   ")


class ExifMetadataExtractor(EnrichmentModule):
    name: str = "exif_metadata"
    dependencies: ClassVar[list[str]] = []

    def __init__(self):
        self.storage = StorageMinio()

        self.asyncpg_pool = None
        # the workflows this module should automatically run in
        self.workflows = ["default"]

    async def should_process(self, object_id: UUID, file_path: str | None = None) -> bool:
        """Determine if this module should run."""
        file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

        # Check if file extension is supported
        extension = file_enriched.extension.lower() if file_enriched.extension else ""
        if extension not in SUPPORTED_EXTENSIONS:
            return False

        # Additional check via magic type for common formats
        magic_lower = file_enriched.magic_type.lower()
        return any(fmt in magic_lower for fmt in ["jpeg", "tiff", "image"])

    async def _analyze_exif(self, file_path: str, file_enriched) -> EnrichmentResult | None:
        """Analyze EXIF metadata and generate enrichment result.

        Args:
            file_path: Path to the image file to analyze
            file_enriched: File enrichment data

        Returns:
            EnrichmentResult or None if analysis fails
        """
        enrichment_result = EnrichmentResult(module_name=self.name, dependencies=self.dependencies)

        try:
            # Open image and extract EXIF
            with Image.open(file_path) as img:
                exif_data = extract_exif_data(img)

            if not exif_data:
                logger.info("No EXIF data found", object_id=file_enriched.object_id)
                return None

            # Store raw EXIF data
            enrichment_result.results = exif_data

            # Create human-readable display file
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8") as tmp_display_file:
                display = format_exif_display(exif_data)
                tmp_display_file.write(display)
                tmp_display_file.flush()

                object_id = await self.storage.upload_file(tmp_display_file.name, project_id=file_enriched.project_id)

                displayable_parsed = Transform(
                    type="displayable_parsed",
                    object_id=object_id,
                    metadata={
                        "file_name": f"{file_enriched.file_name}.exif.txt",
                        "display_type_in_dashboard": "monaco",
                        "default_display": True,
                    },
                )

            enrichment_result.transforms = [displayable_parsed]

            return enrichment_result

        except Exception:
            logger.exception("Error analyzing EXIF data", object_id=file_enriched.object_id)
            return None

    async def process(self, object_id: UUID, file_path: str | None = None) -> EnrichmentResult | None:
        """Process file.

        Args:
            object_id: The object ID of the file
            file_path: Optional path to already downloaded file

        Returns:
            EnrichmentResult or None if processing fails
        """
        try:
            # get the current `file_enriched` FileEnriched object from the database backend
            file_enriched = await get_file_enriched_async(object_id, self.asyncpg_pool)

            # Use provided file_path if available, otherwise download
            if file_path:
                return await self._analyze_exif(file_path, file_enriched)
            else:
                async with self.storage.download(
                    file_enriched.object_id, project_id=file_enriched.project_id
                ) as temp_file:
                    return await self._analyze_exif(temp_file.name, file_enriched)

        except Exception:
            logger.exception(message="Error processing file", file_object_id=object_id)
            return None


def create_enrichment_module() -> EnrichmentModule:
    return ExifMetadataExtractor()
