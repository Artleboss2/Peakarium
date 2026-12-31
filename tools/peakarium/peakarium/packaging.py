# SPDX-License-Identifier: GPL-2.0-or-later
"""Write the Payload tree into an unsigned IPA archive."""

from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path


def write_ipa(payload: Path, destination: Path) -> int:
    """Zip `Payload/...` entries into `destination`. Return the entry count."""
    entries = 0
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(payload.rglob("*"), key=lambda item: item.as_posix()):
            arcname = path.relative_to(payload.parent).as_posix()
            if path.is_symlink():
                info = zipfile.ZipInfo(arcname)
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, os.readlink(path))
            elif path.is_dir():
                archive.write(path, arcname + "/")
            else:
                archive.write(path, arcname)
            entries += 1
    return entries
