"""
routers.upload
==============
File upload endpoints for firmware binaries, ZIP archives, and PCAP captures.

Endpoints
---------
POST /upload    Accept one or more files and return file IDs for downstream use

Each accepted file is saved to disk, assigned a UUID, and its path is
stored in an in-memory registry so other pipeline components can resolve
a file_id back to an absolute path via get_file_path(). For ZIP archive,
option to automate extraction is also supported.
"""

from __future__ import annotations

import re
import uuid
import zipfile
import pathlib

from fastapi import APIRouter, HTTPException, UploadFile, File
from core.registry.file_registry import FileRegistry
from core.responses import UploadResponse
from constants import UPLOAD_DIR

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
    summary="Upload a file",
    description=(
        "Upload a file for use in the audit pipeline.\n\n"
        "**Fields** (required):\n"
        "- `upload_file`  — multipart/form-data, required\n\n"
        "**Parameters** (optional):\n"
        "- `auto_extract` — extract the uploaded Zip archive (throws error if file is not a ZIP archive)\n\n"
        "Supported files include raw firmware binary, ZIP of an extracted "
        "firmware filesystem, or network traffic capture.\n\n"
        "Each accepted file is assigned a UUID. Pass the returned `file_id` "
        "value as prerequisites when triggering an audit run."
    ),
)
async def upload_files(
    upload_file: UploadFile,
    auto_extract: bool = False,
) -> UploadResponse:
    file_id = str(uuid.uuid4())
    safe_name = _safe_filename(upload_file.filename)
    dest = UPLOAD_DIR / f"{file_id}_{safe_name}"
    dest.write_bytes(await upload_file.read())

    result = {
        "file_id": file_id,
        "filename": upload_file.filename,
        "size": dest.stat().st_size,
    }

    if auto_extract:
        safe_name_wo_ext = pathlib.Path(safe_name).stem
        extract_dir = UPLOAD_DIR / f"{file_id}_{safe_name_wo_ext}"
        extract_dir.mkdir(parents=True, exist_ok=True)

        try:
            with zipfile.ZipFile(dest, "r") as zf:
                zf.extractall(extract_dir)
        except zipfile.BadZipFile:
            raise HTTPException(
                status_code=400, detail="Uploaded file is not a valid ZIP archive."
            )
        file_registry.register(file_id, str(extract_dir))
    else:
        file_registry.register(file_id, str(dest))

    return UploadResponse(**result)
