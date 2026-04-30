"""
core.registry.file_registry
========================================
FileRegister  — maintains a registry of uploaded files.

"""

from __future__ import annotations

from constants import UPLOAD_DIR


class FileRegistry:
    """
    Maps opaque ``file_id`` UUIDs to on-disk paths for uploaded files.

    Usage
    -----
    >>> registry = FileRegistry()
    >>> registry.register("abc-123", "/uploads/abc-123_firmware.bin")
    >>> path = registry.get("abc-123")
    """

    def __init__(self) -> None:
        self._files: dict[str, str] = {}

        # Auto list and populate files from UPLOAD_DIR
        scan_dir = UPLOAD_DIR
        if scan_dir.is_dir():
            for entry in scan_dir.iterdir():
                if "_" in entry.name:
                    file_id = entry.name.split("_", 1)[0]
                    if len(file_id.replace("-", "")) == 32:
                        # UUID is 128 bits or 32 hexadecimal characters
                        self._files[file_id] = str(entry)

    # ---- Registration -------------------------------------------------------

    def register(self, file_id: str, path: str) -> "FileRegistry":
        """
        Register a *file_id* → *path* mapping.  Returns ``self`` for fluent chaining.

        Raises
        ------
        ValueError
            If *file_id* is already registered.
        """
        if file_id in self._files:
            raise ValueError(
                f"Duplicate file_id {file_id!r}: already registered as "
                f"{self._files[file_id]!r}."
            )
        self._files[file_id] = path
        return self

    # ---- Look-up ------------------------------------------------------------

    def get(self, file_id: str) -> str:
        """Return the filesystem path for *file_id*, or an empty string if unknown."""
        return self._files.get(file_id, "")

    # ---- Introspection ------------------------------------------------------

    def __len__(self) -> int:
        return len(self._files)

    def __contains__(self, file_id: str) -> bool:
        return file_id in self._files

    def __repr__(self) -> str:
        return f"FileRegistry(files={len(self._files)})"
