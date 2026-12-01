"""Tests for EXIF extraction (audit #116): Exif sub-IFD and signed GPS altitude."""

import io

import pytest
from file_enrichment_modules.exif_metadata.analyzer import (
    EXIF_IFD_POINTER,
    GPS_IFD_POINTER,
    _altitude_ref_is_below_sea_level,
    decode_user_comment,
    extract_exif_data,
    extract_gps_info,
    format_exif_display,
)
from PIL import Image
from PIL.TiffImagePlugin import IFDRational


def _jpeg_with_exif(altitude_ref: bytes | None = b"\x01", with_exif_ifd: bool = True) -> Image.Image:
    img = Image.new("RGB", (4, 4), "white")
    exif = img.getexif()
    exif[0x010F] = "TestMake"  # Make (IFD0)
    exif[0x0110] = "TestModel"  # Model (IFD0)
    if with_exif_ifd:
        sub = exif.get_ifd(EXIF_IFD_POINTER)
        sub[0x9003] = "2024:01:02 03:04:05"  # DateTimeOriginal
        sub[0x829A] = IFDRational(1, 250)  # ExposureTime
        sub[0x829D] = IFDRational(28, 10)  # FNumber
        sub[0x8827] = 400  # ISOSpeedRatings
        sub[0xA434] = "Test Lens 50mm"  # LensModel
        sub[0x9286] = b"ASCII\x00\x00\x00hello comment"  # UserComment
    if altitude_ref is not None:
        gps = exif.get_ifd(GPS_IFD_POINTER)
        gps[1] = "S"  # GPSLatitudeRef
        gps[2] = (IFDRational(33, 1), IFDRational(30, 1), IFDRational(0, 1))
        gps[3] = "W"  # GPSLongitudeRef
        gps[4] = (IFDRational(70, 1), IFDRational(15, 1), IFDRational(0, 1))
        gps[5] = altitude_ref  # GPSAltitudeRef
        gps[6] = IFDRational(25, 1)  # GPSAltitude
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif)
    buf.seek(0)
    return Image.open(buf)


def test_exif_sub_ifd_is_merged():
    with _jpeg_with_exif() as img:
        data = extract_exif_data(img)
    assert data["Make"] == "TestMake"
    assert data["DateTimeOriginal"] == "2024:01:02 03:04:05"
    assert data["ExposureTime"] == pytest.approx(1 / 250)
    assert data["FNumber"] == pytest.approx(2.8)
    assert data["ISOSpeedRatings"] == 400
    assert data["LensModel"] == "Test Lens 50mm"
    assert data["UserComment"] == "hello comment"
    assert "ExifOffset" not in data

    display = format_exif_display(data)
    assert "DateTimeOriginal" in display
    assert "LensModel" in display


def test_below_sea_level_altitude_is_negative():
    with _jpeg_with_exif(altitude_ref=b"\x01") as img:
        data = extract_exif_data(img)
    assert data["GPSInfo"]["GPSAltitudeRef"] == 1
    gps = extract_gps_info(data)
    assert gps["Altitude"] == "-25.0m"
    assert gps["Latitude"] == pytest.approx(-33.5)
    assert gps["Longitude"] == pytest.approx(-70.25)


def test_above_sea_level_altitude_is_positive():
    with _jpeg_with_exif(altitude_ref=b"\x00") as img:
        data = extract_exif_data(img)
    assert extract_gps_info(data)["Altitude"] == "25.0m"


def test_image_without_exif_ifd_or_gps():
    with _jpeg_with_exif(altitude_ref=None, with_exif_ifd=False) as img:
        data = extract_exif_data(img)
    assert data == {"Make": "TestMake", "Model": "TestModel"}
    assert extract_gps_info(data) == {}


def test_image_without_any_exif():
    img = Image.new("RGB", (2, 2))
    assert extract_exif_data(img) == {}
    assert format_exif_display({}) == "No EXIF data found in image."


@pytest.mark.parametrize(
    ("ref", "expected"),
    [
        (b"\x01", True),
        (b"\x00", False),
        (1, True),
        (0, False),
        ("\x01", True),
        ("1", True),
        (b"", False),
        (None, False),
    ],
)
def test_altitude_ref_forms(ref, expected):
    assert _altitude_ref_is_below_sea_level(ref) is expected


def test_invalid_altitude_value_is_skipped():
    assert "Altitude" not in extract_gps_info({"GPSInfo": {"GPSAltitude": "garbage", "GPSAltitudeRef": 1}})


def test_user_comment_variants():
    assert decode_user_comment(b"UNICODE\x00" + "hi".encode("utf-16-le")) == "hi"
    assert decode_user_comment(b"\x00" * 8 + b"plain") == "plain"
    assert decode_user_comment(b"short") == "short"
    # Unknown prefix: fall back to the generic conversion
    assert decode_user_comment(b"XXXXXXXXabc") == "XXXXXXXXabc"
