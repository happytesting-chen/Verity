"""
routers.upload
==============
File upload endpoints for firmware binaries, ZIP archives, and PCAP captures.

Endpoints
---------
POST /upload    Accept one or more files and return file IDs for downstream use

Accepted form fields (all optional, at least one required)
----------------------------------------------------------
capture_pcap   : PCAP traffic capture
firmware_bin   : Raw firmware binary
firmware_zip   : ZIP archive of an extracted firmware filesystem root
                 (automatically extracted on upload)

Each accepted file is saved to disk, assigned a UUID, and its path is
stored in an in-memory registry so other pipeline components can resolve
a file_id back to an absolute path via get_file_path().
"""

from __future__ import annotations

import re
import uuid
import zipfile
import pathlib

from fastapi import APIRouter, HTTPException, UploadFile, File
from core.registry.file_registry import FileRegistry
from core.responses import UploadResponse
from constants import FIRMWARE_UPLOAD_DIR, PCAP_UPLOAD_DIR

# ---------------------------------------------------------------------------
# In-memory file registry
# ---------------------------------------------------------------------------

file_registry = FileRegistry()


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------

router = APIRouter(prefix="/upload", tags=["File Upload"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _safe_filename(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]", "_", name)


# ---------------------------------------------------------------------------
# POST /upload
# ---------------------------------------------------------------------------


@router.post(
    "",
    response_model=UploadResponse,
    summary="Upload firmware or PCAP files",
    description=(
        "Upload one or more files for use in the audit pipeline.\n\n"
        "**Fields** (multipart/form-data, all optional — at least one required):\n"
        "- `capture_pcap` — PCAP traffic capture\n"
        "- `firmware_bin` — raw firmware binary\n"
        "- `firmware_zip` — ZIP of an extracted firmware filesystem root "
        "(automatically extracted server-side)\n\n"
        "Each accepted file is assigned a UUID. Pass the returned `*_file_id` "
        "values as prerequisites when triggering an audit run."
    ),
)
async def upload_files(
    capture_pcap: UploadFile | None = File(default=None),
    firmware_bin: UploadFile | None = File(default=None),
    firmware_zip: UploadFile | None = File(default=None),
) -> UploadResponse:
    result: dict = {}

    if capture_pcap is not None and capture_pcap.filename:
        file_id = str(uuid.uuid4())
        safe_name = _safe_filename(capture_pcap.filename)
        dest = PCAP_UPLOAD_DIR / f"{file_id}_{safe_name}"
        dest.write_bytes(await capture_pcap.read())
        file_registry.register(file_id, str(dest))
        result.update(
            file_id=file_id,
            filename=capture_pcap.filename,
            size=dest.stat().st_size,
        )

    elif firmware_bin is not None and firmware_bin.filename:
        file_id = str(uuid.uuid4())
        safe_name = _safe_filename(firmware_bin.filename)
        dest = FIRMWARE_UPLOAD_DIR / f"{file_id}_{safe_name}"
        dest.write_bytes(await firmware_bin.read())
        file_registry.register(file_id, str(dest))
        result.update(
            file_id=file_id,
            filename=firmware_bin.filename,
            size=dest.stat().st_size,
        )

    elif firmware_zip is not None and firmware_zip.filename:
        file_id = str(uuid.uuid4())
        safe_name = _safe_filename(firmware_zip.filename)
        zip_dest = FIRMWARE_UPLOAD_DIR / f"{file_id}_{safe_name}"
        zip_dest.write_bytes(await firmware_zip.read())

        safe_name_wo_ext = pathlib.Path(safe_name).stem
        extract_dir = FIRMWARE_UPLOAD_DIR / f"{file_id}_{safe_name_wo_ext}"
        extract_dir.mkdir(parents=True, exist_ok=True)

        try:
            zip_size = zip_dest.stat().st_size
            with zipfile.ZipFile(zip_dest, "r") as zf:
                zf.extractall(extract_dir)
        except zipfile.BadZipFile:
            raise HTTPException(
                status_code=400, detail="Uploaded file is not a valid ZIP archive."
            )

        file_registry.register(file_id, str(extract_dir))
        result.update(
            file_id=file_id,
            filename=firmware_zip.filename,
            size=zip_size,
        )

    if not result:
        raise HTTPException(
            status_code=400,
            detail=(
                "No file uploaded. "
                "Use 'capture_pcap', 'firmware_bin', or 'firmware_zip' form fields."
            ),
        )

    return UploadResponse(**result)
