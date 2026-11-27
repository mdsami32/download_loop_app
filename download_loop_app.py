#!/usr/bin/env python3
"""Download Loop — Single-File Approval-Gated Downloader & Safe Archive Extractor.

Everything in one zero-dependency Python 3.9+ file:
  - Core workflow engine: URL/directory validation, side-effect-free planning,
    stdlib streaming downloads via temporary files, Content-Disposition filename
    handling, archive detection (ZIP, TAR, TAR.GZ, TGZ, TAR.BZ2, TBZ2, TAR.XZ,
    TXZ), pre-extraction safety inspection, and reporting.
  - Web server & Webhook Trigger: serves the embedded HTML/CSS/JS UI, stores
    short-lived plans in memory, enforces the plan_id + approved: true boundary,
    and exposes POST /api/plan, POST /api/execute, POST /api/trigger (/webhook),
    GET /api/plans, and GET /api/health.
  - Standalone CLI: run approval-gated downloads directly from the terminal.

Usage:
  python3 download_loop_app.py                         # Start web UI & webhook server on 127.0.0.1:8080
  python3 download_loop_app.py serve --port 8080       # Start server with custom host/port/TTL
  python3 download_loop_app.py run <url> <dir>         # Run interactive approval-gated CLI
  python3 download_loop_app.py run <url> <dir> --approve --json
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from email.message import Message
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import shlex
import shutil
import stat
import sys
import tarfile
import tempfile
import threading
from typing import Any, Optional
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

# ---------------------------------------------------------------------------
# Constants & Errors
# ---------------------------------------------------------------------------

SUPPORTED_SCHEMES = ("http", "https")

ARCHIVE_SUFFIXES: tuple[tuple[str, str], ...] = (
    (".tar.gz", "tar.gz"),
    (".tgz", "tgz"),
    (".tar.bz2", "tar.bz2"),
    (".tbz2", "tbz2"),
    (".tar.xz", "tar.xz"),
    (".txz", "txz"),
    (".tar", "tar"),
    (".zip", "zip"),
)

CONTENT_TYPE_ARCHIVE_MAP: dict[str, str] = {
    "application/zip": "zip",
    "application/x-zip": "zip",
    "application/x-zip-compressed": "zip",
    "multipart/x-zip": "zip",
    "application/x-tar": "tar",
    "application/tar": "tar",
    "application/gzip": "tar.gz",
    "application/x-gzip": "tar.gz",
    "application/x-tgz": "tgz",
    "application/x-bzip2": "tar.bz2",
    "application/x-xz": "tar.xz",
}

DEFAULT_PLAN_TTL_SECONDS = 900
DEFAULT_DOWNLOAD_TIMEOUT = 60
CHUNK_SIZE = 65536


class DownloadLoopError(Exception):
    """Base error for Download Loop operations."""


class ValidationError(DownloadLoopError):
    """Raised when URL, destination directory, or plan inputs are invalid."""


class OverwriteError(DownloadLoopError):
    """Raised when a target file already exists and overwrite is not approved."""


class ArchiveSafetyError(DownloadLoopError):
    """Raised when an archive contains unsafe or unsupported entries."""


class DownloadError(DownloadLoopError):
    """Raised when a network download fails."""


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class DownloadPlan:
    plan_id: str
    normalized_url: str
    destination_directory: str
    inferred_filename: str
    destination_path: str
    archive_type: Optional[str]
    extraction_path: Optional[str]
    proposed_command: str
    overwrite: bool
    overwrite_policy: str
    safety_notes: list[str]
    entry_point: str = "cli"
    status: str = "pending"
    created_at: str = ""
    expires_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        if not self.expires_at:
            return False
        current = now or datetime.now(timezone.utc)
        expiry = datetime.fromisoformat(self.expires_at)
        return current >= expiry


@dataclass
class ExecutionResult:
    plan_id: str
    normalized_url: str
    destination_directory: str
    final_filename: str
    downloaded_path: str
    byte_count: int
    content_type: Optional[str]
    archive_type: Optional[str]
    extraction_path: Optional[str]
    extracted_file_count: int
    extracted_files: list[str] = field(default_factory=list)
    overwrite_applied: bool = False
    completed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Validation, Planning, Download Engine & Archive Safety Layer
# ---------------------------------------------------------------------------


def validate_and_normalize_url(raw_url: str) -> str:
    """Validate an HTTP/HTTPS URL and return a normalized form."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValidationError("A non-empty download URL is required.")

    candidate = raw_url.strip()
    parsed = urllib.parse.urlsplit(candidate)
    scheme = parsed.scheme.lower()
    if scheme not in SUPPORTED_SCHEMES:
        raise ValidationError(
            f"Unsupported URL scheme '{parsed.scheme or 'none'}'. Only http and https are allowed."
        )
    if not parsed.netloc or not parsed.hostname:
        raise ValidationError("Download URL must include a valid hostname.")

    netloc = parsed.netloc
    if parsed.hostname:
        host_lower = parsed.hostname.lower()
        host_formatted = (
            f"[{host_lower}]"
            if ":" in host_lower and not host_lower.startswith("[")
            else host_lower
        )
        userinfo = ""
        if parsed.username is not None:
            userinfo = urllib.parse.quote(parsed.username, safe="")
            if parsed.password is not None:
                userinfo += ":" + urllib.parse.quote(parsed.password, safe="")
            userinfo += "@"
        port = f":{parsed.port}" if parsed.port else ""
        netloc = f"{userinfo}{host_formatted}{port}"

    return urllib.parse.urlunsplit(
        (scheme, netloc, parsed.path or "/", parsed.query, "")
    )


def validate_destination_directory(raw_directory: str) -> str:
    """Validate that the destination directory is an absolute path and resolve it."""
    if not isinstance(raw_directory, str) or not raw_directory.strip():
        raise ValidationError("An absolute destination directory is required.")

    cleaned = raw_directory.strip()
    if "\x00" in cleaned:
        raise ValidationError("Destination directory contains an invalid null byte.")

    if not os.path.isabs(cleaned):
        raise ValidationError(
            f"Destination directory must be an absolute path (got '{cleaned}')."
        )

    resolved = os.path.abspath(os.path.normpath(cleaned))
    if os.path.exists(resolved) and not os.path.isdir(resolved):
        raise ValidationError(
            f"Destination path '{resolved}' exists and is not a directory."
        )
    return resolved


def sanitize_filename(raw_name: str, fallback: str = "download.bin") -> str:
    """Extract a safe single-segment filename without directory traversal."""
    if not raw_name:
        return fallback
    cleaned = raw_name.strip().strip('"').strip("'").replace("\\", "/")
    cleaned = posixpath.basename(cleaned.rstrip("/"))
    cleaned = cleaned.replace("\x00", "").strip()
    if not cleaned or cleaned in (".", ".."):
        return fallback
    return cleaned


def infer_filename_from_url(url: str) -> str:
    """Infer a safe filename from a URL's path component."""
    parsed = urllib.parse.urlsplit(url)
    unquoted_path = urllib.parse.unquote(parsed.path)
    candidate = posixpath.basename(unquoted_path.rstrip("/"))
    return sanitize_filename(candidate, fallback="download.bin")


def parse_content_disposition_filename(header_value: Optional[str]) -> Optional[str]:
    """Extract a filename from a Content-Disposition HTTP header if present."""
    if not header_value:
        return None
    msg = Message()
    msg["Content-Disposition"] = header_value
    filename = msg.get_filename()
    if not filename:
        return None
    if isinstance(filename, tuple):
        charset, _lang, value = filename
        filename = (
            value.decode(charset or "utf-8", errors="replace")
            if isinstance(value, bytes)
            else str(value)
        )
    return sanitize_filename(filename, fallback="") or None


def detect_archive_type(
    filename: str, content_type: Optional[str] = None
) -> Optional[str]:
    """Detect supported archive type from filename first, then Content-Type."""
    lower_name = (filename or "").lower()
    for suffix, archive_type in ARCHIVE_SUFFIXES:
        if lower_name.endswith(suffix):
            return archive_type

    if content_type:
        mime = content_type.split(";", 1)[0].strip().lower()
        if mime in CONTENT_TYPE_ARCHIVE_MAP:
            return CONTENT_TYPE_ARCHIVE_MAP[mime]
    return None


def strip_archive_suffix(filename: str, archive_type: Optional[str]) -> str:
    """Return a safe directory name derived from an archive's filename."""
    lower_name = filename.lower()
    for suffix, mapped_type in ARCHIVE_SUFFIXES:
        if lower_name.endswith(suffix) and (
            archive_type is None or mapped_type == archive_type
        ):
            stem = filename[: -len(suffix)]
            return sanitize_filename(stem, fallback="extracted")
    return sanitize_filename(Path(filename).stem, fallback="extracted")


def compute_extraction_path(
    destination_directory: str, filename: str, archive_type: Optional[str]
) -> Optional[str]:
    """Compute the named extraction directory below destination_directory."""
    if not archive_type:
        return None
    folder_name = strip_archive_suffix(filename, archive_type)
    return os.path.join(destination_directory, folder_name)


def build_proposed_command(normalized_url: str, destination_path: str) -> str:
    """Format an informational curl-style command representing the download."""
    return (
        f"curl -fSL -o {shlex.quote(destination_path)} {shlex.quote(normalized_url)}"
    )


def build_plan(
    url: str,
    directory: str,
    *,
    overwrite: bool = False,
    entry_point: str = "cli",
    ttl_seconds: int = DEFAULT_PLAN_TTL_SECONDS,
) -> DownloadPlan:
    """Validate inputs and construct a reviewable DownloadPlan without side effects."""
    normalized_url = validate_and_normalize_url(url)
    resolved_dir = validate_destination_directory(directory)
    inferred_filename = infer_filename_from_url(normalized_url)
    destination_path = os.path.join(resolved_dir, inferred_filename)
    archive_type = detect_archive_type(inferred_filename)
    extraction_path = compute_extraction_path(
        resolved_dir, inferred_filename, archive_type
    )
    proposed_command = build_proposed_command(normalized_url, destination_path)

    overwrite_policy = (
        "Overwrite approved: existing destination and extracted files may be replaced."
        if overwrite
        else "Protect existing files: existing destination and extracted files will not be overwritten."
    )

    safety_notes = [
        "No directories or files are created during planning.",
        "Execution uses Python's standard library (no shell command execution).",
        "Transfer streams into a temporary file and commits only after completion.",
        "Final filename honors the server's Content-Disposition header when provided.",
    ]
    if archive_type:
        safety_notes.append(
            f"Archive detected ({archive_type.upper()}): every member will be inspected for "
            "absolute paths, parent traversal, symlinks, hard links, device files, and unsupported entries before extraction."
        )
        safety_notes.append(f"Safe extraction target: {extraction_path}")
    else:
        safety_notes.append(
            "Filename does not indicate an archive; if the response Content-Type indicates a supported archive, safe inspection and extraction will apply automatically."
        )

    now = datetime.now(timezone.utc)
    expires = now + timedelta(seconds=ttl_seconds)

    return DownloadPlan(
        plan_id=uuid.uuid4().hex[:12],
        normalized_url=normalized_url,
        destination_directory=resolved_dir,
        inferred_filename=inferred_filename,
        destination_path=destination_path,
        archive_type=archive_type,
        extraction_path=extraction_path,
        proposed_command=proposed_command,
        overwrite=bool(overwrite),
        overwrite_policy=overwrite_policy,
        safety_notes=safety_notes,
        entry_point=entry_point,
        status="pending",
        created_at=now.isoformat(),
        expires_at=expires.isoformat(),
    )


def _validate_archive_member_path(member_name: str, extraction_root: str) -> str:
    """Validate an archive member path and return its resolved absolute path."""
    if not member_name or "\x00" in member_name:
        raise ArchiveSafetyError(f"Invalid archive member path: {member_name!r}")

    normalized_slashes = member_name.replace("\\", "/")
    if normalized_slashes.startswith("/") or normalized_slashes.startswith("\\"):
        raise ArchiveSafetyError(
            f"Rejected archive member with absolute path: '{member_name}'"
        )

    if (
        len(normalized_slashes) >= 2
        and normalized_slashes[1] == ":"
        and normalized_slashes[0].isalpha()
    ):
        raise ArchiveSafetyError(
            f"Rejected archive member with drive prefix: '{member_name}'"
        )

    parts = PurePosixPath(normalized_slashes).parts
    if any(part == ".." for part in parts):
        raise ArchiveSafetyError(
            f"Rejected archive member with parent-directory traversal: '{member_name}'"
        )

    rel_parts = [p for p in parts if p not in ("", ".")]
    root_real = os.path.realpath(extraction_root)
    target_path = (
        os.path.realpath(os.path.join(root_real, *rel_parts))
        if rel_parts
        else root_real
    )

    if os.path.commonpath([root_real, target_path]) != root_real:
        raise ArchiveSafetyError(
            f"Rejected archive member escaping extraction root: '{member_name}'"
        )
    return target_path


def _inspect_and_extract_zip(
    archive_path: str, extraction_root: str, *, overwrite: bool
) -> list[str]:
    try:
        zf = zipfile.ZipFile(archive_path, "r")
    except zipfile.BadZipFile as exc:
        raise ArchiveSafetyError(f"Invalid or corrupted ZIP archive: {exc}") from exc

    with zf:
        planned_members: list[tuple[zipfile.ZipInfo, str, bool]] = []
        for info in zf.infolist():
            target_path = _validate_archive_member_path(info.filename, extraction_root)

            unix_mode = info.external_attr >> 16
            if unix_mode:
                if stat.S_ISLNK(unix_mode):
                    raise ArchiveSafetyError(
                        f"Rejected symbolic link in ZIP archive: '{info.filename}'"
                    )
                if (
                    stat.S_ISBLK(unix_mode)
                    or stat.S_ISCHR(unix_mode)
                    or stat.S_ISFIFO(unix_mode)
                    or stat.S_ISSOCK(unix_mode)
                ):
                    raise ArchiveSafetyError(
                        f"Rejected special/device entry in ZIP archive: '{info.filename}'"
                    )

            is_dir = info.is_dir() or info.filename.endswith("/")
            if not is_dir and os.path.exists(target_path) and not overwrite:
                raise OverwriteError(
                    f"Extracted file already exists and overwrite is disabled: '{target_path}'"
                )
            planned_members.append((info, target_path, is_dir))

        os.makedirs(extraction_root, exist_ok=True)
        extracted_files: list[str] = []
        root_real = os.path.realpath(extraction_root)

        for info, target_path, is_dir in planned_members:
            if is_dir:
                os.makedirs(target_path, exist_ok=True)
                continue

            parent = os.path.dirname(target_path)
            if parent:
                os.makedirs(parent, exist_ok=True)

            with zf.open(info, "r") as src, open(target_path, "wb") as dst:
                shutil.copyfileobj(src, dst, CHUNK_SIZE)

            extracted_files.append(os.path.relpath(target_path, root_real))

        return extracted_files


def _tar_open_mode(archive_type: str) -> str:
    modes = {
        "tar": "r:",
        "tar.gz": "r:gz",
        "tgz": "r:gz",
        "tar.bz2": "r:bz2",
        "tbz2": "r:bz2",
        "tar.xz": "r:xz",
        "txz": "r:xz",
    }
    if archive_type not in modes:
        raise ArchiveSafetyError(f"Unsupported TAR archive type: '{archive_type}'")
    return modes[archive_type]


def _inspect_and_extract_tar(
    archive_path: str, archive_type: str, extraction_root: str, *, overwrite: bool
) -> list[str]:
    mode = _tar_open_mode(archive_type)
    try:
        tf = tarfile.open(archive_path, mode)
    except (tarfile.TarError, OSError) as exc:
        raise ArchiveSafetyError(
            f"Invalid or corrupted {archive_type.upper()} archive: {exc}"
        ) from exc

    with tf:
        planned_members: list[tuple[tarfile.TarInfo, str]] = []
        for member in tf.getmembers():
            if member.issym():
                raise ArchiveSafetyError(
                    f"Rejected symbolic link in TAR archive: '{member.name}'"
                )
            if member.islnk():
                raise ArchiveSafetyError(
                    f"Rejected hard link in TAR archive: '{member.name}'"
                )
            if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                raise ArchiveSafetyError(
                    f"Rejected device/FIFO entry in TAR archive: '{member.name}'"
                )
            if not (member.isreg() or member.isdir()):
                raise ArchiveSafetyError(
                    f"Rejected unsupported TAR entry type ({member.type!r}): '{member.name}'"
                )

            target_path = _validate_archive_member_path(member.name, extraction_root)

            if member.isreg() and os.path.exists(target_path) and not overwrite:
                raise OverwriteError(
                    f"Extracted file already exists and overwrite is disabled: '{target_path}'"
                )
            planned_members.append((member, target_path))

        os.makedirs(extraction_root, exist_ok=True)
        extracted_files: list[str] = []
        root_real = os.path.realpath(extraction_root)

        for member, target_path in planned_members:
            if member.isdir():
                os.makedirs(target_path, exist_ok=True)
                continue

            parent = os.path.dirname(target_path)
            if parent:
                os.makedirs(parent, exist_ok=True)

            src = tf.extractfile(member)
            if src is None:
                raise ArchiveSafetyError(
                    f"Unable to read regular file entry '{member.name}' from archive."
                )
            with src, open(target_path, "wb") as dst:
                shutil.copyfileobj(src, dst, CHUNK_SIZE)

            extracted_files.append(os.path.relpath(target_path, root_real))

        return extracted_files


def safe_extract_archive(
    archive_path: str,
    destination_directory: str,
    final_filename: str,
    archive_type: str,
    *,
    overwrite: bool = False,
) -> tuple[str, list[str]]:
    """Inspect and safely extract an archive into a named directory under destination_directory."""
    extraction_root = compute_extraction_path(
        destination_directory, final_filename, archive_type
    )
    if not extraction_root:
        raise ArchiveSafetyError("Could not determine extraction directory.")

    if archive_type == "zip":
        files = _inspect_and_extract_zip(
            archive_path, extraction_root, overwrite=overwrite
        )
    elif archive_type in ("tar", "tar.gz", "tgz", "tar.bz2", "tbz2", "tar.xz", "txz"):
        files = _inspect_and_extract_tar(
            archive_path, archive_type, extraction_root, overwrite=overwrite
        )
    else:
        raise ArchiveSafetyError(f"Unsupported archive type: '{archive_type}'")

    return extraction_root, files


def execute_plan(
    plan: DownloadPlan,
    *,
    approved: bool = False,
    overwrite: Optional[bool] = None,
    timeout: int = DEFAULT_DOWNLOAD_TIMEOUT,
) -> ExecutionResult:
    """Execute an approved DownloadPlan."""
    if approved is not True:
        raise ValidationError(
            "Explicit approval (approved=True) is required before execution."
        )
    if plan.is_expired():
        raise ValidationError(f"Plan '{plan.plan_id}' has expired and cannot execute.")

    allow_overwrite = plan.overwrite if overwrite is None else bool(overwrite)
    dest_dir = validate_destination_directory(plan.destination_directory)
    os.makedirs(dest_dir, exist_ok=True)

    req = urllib.request.Request(
        plan.normalized_url,
        headers={"User-Agent": "DownloadLoop/1.0 (+python-stdlib)"},
    )

    tmp_path: Optional[str] = None
    byte_count = 0
    content_type: Optional[str] = None
    final_filename = plan.inferred_filename

    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            headers = response.headers
            content_type = headers.get("Content-Type") if headers else None
            cd_header = headers.get("Content-Disposition") if headers else None
            cd_filename = parse_content_disposition_filename(cd_header)
            if cd_filename:
                final_filename = cd_filename

            final_path = os.path.join(dest_dir, final_filename)
            if os.path.exists(final_path) and not allow_overwrite:
                raise OverwriteError(
                    f"Destination file already exists and overwrite is not approved: '{final_path}'"
                )

            fd, tmp_path = tempfile.mkstemp(
                prefix=".download_loop_", suffix=".part", dir=dest_dir
            )
            with os.fdopen(fd, "wb") as tmp_file:
                while True:
                    chunk = response.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    tmp_file.write(chunk)
                    byte_count += len(chunk)

        if os.path.exists(final_path) and not allow_overwrite:
            raise OverwriteError(
                f"Destination file already exists and overwrite is not approved: '{final_path}'"
            )

        os.replace(tmp_path, final_path)
        tmp_path = None
    except (urllib.error.URLError, OSError) as exc:
        if isinstance(exc, DownloadLoopError):
            raise
        raise DownloadError(
            f"Download failed for '{plan.normalized_url}': {exc}"
        ) from exc
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    detected_archive = detect_archive_type(final_filename, content_type)
    extraction_path: Optional[str] = None
    extracted_files: list[str] = []

    if detected_archive:
        extraction_path, extracted_files = safe_extract_archive(
            final_path,
            dest_dir,
            final_filename,
            detected_archive,
            overwrite=allow_overwrite,
        )

    plan.status = "executed"
    return ExecutionResult(
        plan_id=plan.plan_id,
        normalized_url=plan.normalized_url,
        destination_directory=dest_dir,
        final_filename=final_filename,
        downloaded_path=final_path,
        byte_count=byte_count,
        content_type=content_type,
        archive_type=detected_archive,
        extraction_path=extraction_path,
        extracted_file_count=len(extracted_files),
        extracted_files=extracted_files,
        overwrite_applied=allow_overwrite,
        completed_at=datetime.now(timezone.utc).isoformat(),
    )


# ---------------------------------------------------------------------------
# In-Memory Plan Store & HTTP Server
# ---------------------------------------------------------------------------


class PlanStore:
    """Thread-safe in-memory store for short-lived approval-gated plans."""

    def __init__(self, ttl_seconds: int = DEFAULT_PLAN_TTL_SECONDS) -> None:
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._plans: dict[str, DownloadPlan] = {}
        self._results: dict[str, ExecutionResult] = {}

    def _prune_expired_locked(self) -> None:
        now = datetime.now(timezone.utc)
        for plan in self._plans.values():
            if plan.status == "pending" and plan.is_expired(now):
                plan.status = "expired"

    def create_plan(
        self,
        url: str,
        directory: str,
        *,
        overwrite: bool = False,
        entry_point: str = "web",
    ) -> DownloadPlan:
        plan = build_plan(
            url,
            directory,
            overwrite=overwrite,
            entry_point=entry_point,
            ttl_seconds=self.ttl_seconds,
        )
        with self._lock:
            self._prune_expired_locked()
            self._plans[plan.plan_id] = plan
        return plan

    def list_plans(self) -> list[dict[str, Any]]:
        with self._lock:
            self._prune_expired_locked()
            items: list[dict[str, Any]] = []
            for plan in reversed(list(self._plans.values())):
                entry = plan.to_dict()
                if plan.plan_id in self._results:
                    entry["result"] = self._results[plan.plan_id].to_dict()
                items.append(entry)
            return items

    def execute_plan(
        self,
        plan_id: str,
        *,
        approved: Any,
        overwrite: Optional[bool] = None,
    ) -> tuple[DownloadPlan, ExecutionResult]:
        if approved is not True:
            raise ValidationError(
                "Execution blocked: request must include approved: true."
            )

        with self._lock:
            self._prune_expired_locked()
            plan = self._plans.get(plan_id)
            if plan is None:
                raise KeyError(f"Unknown plan_id '{plan_id}'.")
            if plan.is_expired() or plan.status == "expired":
                plan.status = "expired"
                raise TimeoutError(f"Plan '{plan_id}' has expired.")
            if plan.status == "executed":
                raise RuntimeError(f"Plan '{plan_id}' has already been executed.")
            if plan.status == "running":
                raise RuntimeError(f"Plan '{plan_id}' is already executing.")
            plan.status = "running"

        try:
            result = execute_plan(plan, approved=True, overwrite=overwrite)
        except Exception:
            with self._lock:
                plan.status = "pending"
            raise

        with self._lock:
            plan.status = "executed"
            self._results[plan.plan_id] = result
        return plan, result


# ---------------------------------------------------------------------------
# Embedded Lightweight Frontend (HTML + CSS + JS)
# ---------------------------------------------------------------------------

INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Download Loop — Approval-Gated Downloader</title>
  <style>
    :root {
      --bg: #f4f6f9;
      --surface: #ffffff;
      --surface-subtle: #f8fafc;
      --border: #dde3ec;
      --text: #142033;
      --text-muted: #54647a;
      --primary: #1d4ed8;
      --primary-hover: #1e40af;
      --approve: #0f766e;
      --approve-hover: #115e59;
      --danger-bg: #fef2f2;
      --danger-border: #fecaca;
      --danger-text: #991b1b;
      --safe-bg: #ecfdf5;
      --safe-text: #065f46;
      --warn-bg: #fffbeb;
      --warn-text: #92400e;
      --radius: 10px;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: var(--sans); background: var(--bg); color: var(--text); line-height: 1.5; }
    .page-shell { max-width: 1180px; margin: 0 auto; padding: 28px 20px 48px; }
    .app-header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 24px; }
    .brand { display: flex; align-items: center; gap: 14px; }
    .brand-mark { display: inline-flex; align-items: center; justify-content: center; width: 44px; height: 44px; border-radius: 10px; background: var(--text); color: #fff; font-weight: 700; letter-spacing: 0.04em; font-size: 1rem; }
    .app-header h1 { margin: 0; font-size: 1.45rem; line-height: 1.2; }
    .subtitle { margin: 2px 0 0; color: var(--text-muted); font-size: 0.92rem; }
    .header-badges { display: flex; gap: 8px; flex-wrap: wrap; }
    .badge { display: inline-flex; align-items: center; padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }
    .badge-neutral { background: #e6ecf5; color: #25364d; }
    .badge-safe, .badge-success { background: var(--safe-bg); color: var(--safe-text); }
    .badge-warn { background: var(--warn-bg); color: var(--warn-text); }
    .layout-grid { display: grid; grid-template-columns: minmax(320px, 430px) 1fr; gap: 20px; align-items: start; }
    @media (max-width: 880px) { .layout-grid { grid-template-columns: 1fr; } }
    .column-left, .column-right { display: flex; flex-direction: column; gap: 20px; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 20px 22px; box-shadow: 0 1px 2px rgba(20, 32, 51, 0.04); }
    .card-header { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 10px; }
    .card-header h2 { margin: 0; font-size: 1.05rem; }
    .hint { margin: 0 0 16px; color: var(--text-muted); font-size: 0.88rem; }
    .field { margin-bottom: 14px; }
    .field label { display: block; font-size: 0.84rem; font-weight: 600; margin-bottom: 5px; }
    .field input[type="url"], .field input[type="text"] { width: 100%; padding: 10px 12px; border: 1px solid var(--border); border-radius: 7px; font-size: 0.92rem; font-family: var(--mono); color: var(--text); background: var(--surface); }
    .field input:focus { outline: 2px solid rgba(29, 78, 216, 0.22); border-color: var(--primary); }
    .checkbox-row { display: flex; align-items: flex-start; gap: 9px; font-size: 0.88rem; cursor: pointer; margin-bottom: 14px; }
    .checkbox-row input { margin-top: 3px; }
    .actions { display: flex; gap: 10px; }
    button { font-family: var(--sans); font-size: 0.9rem; font-weight: 600; border-radius: 7px; cursor: pointer; border: none; padding: 10px 16px; transition: background 0.15s ease, opacity 0.15s ease; }
    button:disabled { opacity: 0.48; cursor: not-allowed; }
    .btn-primary { background: var(--primary); color: #fff; }
    .btn-primary:hover:not(:disabled) { background: var(--primary-hover); }
    .btn-approve { background: var(--approve); color: #fff; }
    .btn-approve:hover:not(:disabled) { background: var(--approve-hover); }
    .btn-ghost { background: transparent; color: var(--primary); padding: 5px 9px; font-size: 0.82rem; }
    .btn-ghost:hover { background: #eef3fc; }
    .alert { margin-top: 14px; padding: 10px 12px; border-radius: 7px; font-size: 0.88rem; }
    .alert-error { background: var(--danger-bg); border: 1px solid var(--danger-border); color: var(--danger-text); }
    .hidden { display: none !important; }
    .empty-panel, .empty-state { color: var(--text-muted); font-size: 0.9rem; margin: 4px 0; }
    .detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px 16px; margin: 0 0 16px; }
    .detail-grid .span-2 { grid-column: span 2; }
    .detail-grid dt { font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); margin-bottom: 3px; }
    .detail-grid dd { margin: 0; font-size: 0.92rem; }
    code { font-family: var(--mono); font-size: 0.85rem; }
    .wrap-code { word-break: break-all; }
    .command-box { margin: 0; padding: 10px 12px; background: #0f172a; color: #e2e8f0; border-radius: 7px; font-family: var(--mono); font-size: 0.82rem; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
    .safety-box, .files-box { background: var(--surface-subtle); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; margin-bottom: 16px; }
    .safety-box h3, .files-box h3 { margin: 0 0 8px; font-size: 0.86rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted); }
    .safety-box ul, .files-box ul { margin: 0; padding-left: 18px; font-size: 0.86rem; }
    .safety-box li, .files-box li { margin-bottom: 4px; }
    .approval-gate { border-top: 1px solid var(--border); padding-top: 14px; }
    .approval-check { font-weight: 500; }
    .plans-list { display: flex; flex-direction: column; gap: 8px; }
    .plan-item { width: 100%; text-align: left; background: var(--surface-subtle); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; color: var(--text); }
    .plan-item:hover { border-color: var(--primary); }
    .plan-item.active { border-color: var(--primary); background: #eff6ff; }
    .plan-item-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 4px; }
    .plan-item-url { display: block; font-family: var(--mono); font-size: 0.78rem; color: var(--text-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  </style>
</head>
<body>
  <div class="page-shell">
    <header class="app-header">
      <div class="brand">
        <span class="brand-mark" aria-hidden="true">DL</span>
        <div>
          <h1>Download Loop</h1>
          <p class="subtitle">Approval-gated file download &amp; safe archive extraction</p>
        </div>
      </div>
      <div class="header-badges">
        <span class="badge badge-neutral">Plan &rarr; Approve &rarr; Execute</span>
        <span class="badge badge-safe">Zero Shell Execution</span>
      </div>
    </header>

    <main class="layout-grid">
      <section class="column-left">
        <div class="card">
          <div class="card-header">
            <h2>1. Request Download Plan</h2>
            <button type="button" id="fill-demo-btn" class="btn-ghost">Fill demo values</button>
          </div>
          <p class="hint">Planning validates your URL and destination without creating directories or downloading anything.</p>
          <form id="plan-form" novalidate>
            <div class="field">
              <label for="url-input">Download URL (HTTP / HTTPS)</label>
              <input id="url-input" name="url" type="url" placeholder="https://github.com/octocat/Hello-World/archive/refs/heads/master.zip" required />
            </div>
            <div class="field">
              <label for="dir-input">Absolute Destination Directory</label>
              <input id="dir-input" name="directory" type="text" placeholder="/tmp/download-loop-app-smoke" required />
            </div>
            <label class="checkbox-row">
              <input id="overwrite-input" name="overwrite" type="checkbox" />
              <span>Allow overwriting existing destination or extracted files</span>
            </label>
            <div class="actions">
              <button type="submit" id="generate-plan-btn" class="btn-primary">Generate plan</button>
            </div>
          </form>
          <div id="form-error" class="alert alert-error hidden" role="alert"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <h2>Session &amp; Webhook Trigger Queue</h2>
            <button type="button" id="refresh-plans-btn" class="btn-ghost">Refresh</button>
          </div>
          <p class="hint">Requests arriving via <code>POST /api/trigger</code> land here awaiting your review and approval.</p>
          <div id="plans-list" class="plans-list"><p class="empty-state">No plans in this session yet.</p></div>
        </div>
      </section>

      <section class="column-right">
        <div id="plan-card" class="card">
          <div class="card-header">
            <h2>2. Review &amp; Approve Plan</h2>
            <span id="plan-status-badge" class="badge badge-neutral hidden">Pending</span>
          </div>
          <div id="plan-empty" class="empty-panel">
            <p>Generate a plan or select a pending webhook request to inspect its exact filesystem impact before anything runs.</p>
          </div>
          <div id="plan-details" class="hidden">
            <dl class="detail-grid">
              <div><dt>Plan ID</dt><dd><code id="plan-id"></code></dd></div>
              <div><dt>Entry Point</dt><dd id="plan-entry-point"></dd></div>
              <div class="span-2"><dt>Normalized URL</dt><dd><code id="plan-url" class="wrap-code"></code></dd></div>
              <div class="span-2"><dt>Resolved Destination</dt><dd><code id="plan-dir" class="wrap-code"></code></dd></div>
              <div><dt>Inferred Filename</dt><dd><code id="plan-filename"></code></dd></div>
              <div><dt>Archive Handling</dt><dd id="plan-archive"></dd></div>
              <div class="span-2" id="plan-extract-row"><dt>Extraction Directory</dt><dd><code id="plan-extract-path" class="wrap-code"></code></dd></div>
              <div class="span-2"><dt>Overwrite Policy</dt><dd id="plan-overwrite-policy"></dd></div>
              <div class="span-2"><dt>Proposed Command (informational)</dt><dd><pre id="plan-command" class="command-box"></pre></dd></div>
            </dl>
            <div class="safety-box">
              <h3>Safety Notes</h3>
              <ul id="plan-safety-notes"></ul>
            </div>
            <div id="approval-gate" class="approval-gate">
              <label class="checkbox-row approval-check">
                <input id="approve-checkbox" type="checkbox" />
                <span>I have reviewed the source, destination, extraction path, and overwrite policy, and I approve execution.</span>
              </label>
              <div class="actions">
                <button type="button" id="execute-btn" class="btn-approve" disabled>Approve and execute</button>
              </div>
            </div>
            <div id="execute-error" class="alert alert-error hidden" role="alert"></div>
          </div>
        </div>

        <div id="result-card" class="card hidden">
          <div class="card-header">
            <h2>3. Execution Result</h2>
            <span class="badge badge-success">Completed</span>
          </div>
          <dl class="detail-grid">
            <div class="span-2"><dt>Downloaded Path</dt><dd><code id="res-path" class="wrap-code"></code></dd></div>
            <div><dt>Byte Count</dt><dd id="res-bytes"></dd></div>
            <div><dt>Archive Type</dt><dd id="res-archive"></dd></div>
            <div class="span-2" id="res-extract-row"><dt>Extraction Path</dt><dd><code id="res-extract-path" class="wrap-code"></code></dd></div>
            <div><dt>Extracted Files</dt><dd id="res-file-count"></dd></div>
            <div><dt>Content-Type</dt><dd id="res-content-type"></dd></div>
          </dl>
          <div id="res-files-box" class="files-box hidden">
            <h3>Extracted File Manifest</h3>
            <ul id="res-files-list"></ul>
          </div>
        </div>
      </section>
    </main>
  </div>
  <script>
  (() => {
    const el = (id) => document.getElementById(id);
    const planForm = el("plan-form"), urlInput = el("url-input"), dirInput = el("dir-input"),
      overwriteInput = el("overwrite-input"), generateBtn = el("generate-plan-btn"),
      fillDemoBtn = el("fill-demo-btn"), refreshPlansBtn = el("refresh-plans-btn"),
      formError = el("form-error"), plansList = el("plans-list"),
      planEmpty = el("plan-empty"), planDetails = el("plan-details"),
      planStatusBadge = el("plan-status-badge"), approvalGate = el("approval-gate"),
      approveCheckbox = el("approve-checkbox"), executeBtn = el("execute-btn"),
      executeError = el("execute-error"), resultCard = el("result-card");

    let activePlan = null, sessionPlans = [];

    const showError = (node, msg) => { node.textContent = msg; node.classList.remove("hidden"); };
    const clearError = (node) => { node.textContent = ""; node.classList.add("hidden"); };
    const formatBytes = (b) => {
      if (typeof b !== "number") return "0 bytes";
      if (b < 1024) return `${b} bytes`;
      if (b < 1048576) return `${(b / 1024).toFixed(1)} KB (${b.toLocaleString()} bytes)`;
      return `${(b / 1048576).toFixed(2)} MB (${b.toLocaleString()} bytes)`;
    };

    function renderResult(result) {
      resultCard.classList.remove("hidden");
      el("res-path").textContent = result.downloaded_path;
      el("res-bytes").textContent = formatBytes(result.byte_count);
      el("res-archive").textContent = result.archive_type ? result.archive_type.toUpperCase() : "None";
      el("res-content-type").textContent = result.content_type || "Not provided";
      el("res-extract-row").classList.toggle("hidden", !result.extraction_path);
      if (result.extraction_path) el("res-extract-path").textContent = result.extraction_path;
      el("res-file-count").textContent = String(result.extracted_file_count ?? 0);
      const list = el("res-files-list");
      list.innerHTML = "";
      const hasFiles = Array.isArray(result.extracted_files) && result.extracted_files.length > 0;
      el("res-files-box").classList.toggle("hidden", !hasFiles);
      if (hasFiles) {
        for (const f of result.extracted_files) {
          const li = document.createElement("li");
          const code = document.createElement("code");
          code.textContent = f;
          li.appendChild(code);
          list.appendChild(li);
        }
      }
    }

    function renderPlansList() {
      plansList.innerHTML = "";
      if (!sessionPlans.length) {
        plansList.innerHTML = '<p class="empty-state">No plans in this session yet.</p>';
        return;
      }
      for (const plan of sessionPlans) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "plan-item" + (activePlan && activePlan.plan_id === plan.plan_id ? " active" : "");
        const top = document.createElement("div");
        top.className = "plan-item-top";
        const title = document.createElement("strong");
        title.textContent = `${plan.inferred_filename} (${plan.plan_id})`;
        const badge = document.createElement("span");
        badge.className = "badge " + (plan.status === "executed" ? "badge-success" : plan.entry_point === "webhook" ? "badge-warn" : "badge-neutral");
        badge.textContent = plan.entry_point === "webhook" && plan.status === "pending" ? "WEBHOOK \\u2022 PENDING" : plan.status.toUpperCase();
        top.append(title, badge);
        const urlSpan = document.createElement("span");
        urlSpan.className = "plan-item-url";
        urlSpan.textContent = `${plan.normalized_url} -> ${plan.destination_directory}`;
        btn.append(top, urlSpan);
        btn.addEventListener("click", () => renderPlan(plan));
        plansList.appendChild(btn);
      }
    }

    function renderPlan(plan) {
      activePlan = plan;
      clearError(executeError);
      planEmpty.classList.add("hidden");
      planDetails.classList.remove("hidden");
      planStatusBadge.classList.remove("hidden");
      planStatusBadge.textContent = plan.status.toUpperCase();
      planStatusBadge.className = "badge " + (plan.status === "executed" ? "badge-success" : plan.status === "expired" ? "badge-warn" : "badge-neutral");
      el("plan-id").textContent = plan.plan_id;
      el("plan-entry-point").textContent = plan.entry_point === "webhook" ? "Webhook Trigger" : "Browser App";
      el("plan-url").textContent = plan.normalized_url;
      el("plan-dir").textContent = plan.destination_directory;
      el("plan-filename").textContent = plan.inferred_filename;
      el("plan-archive").textContent = plan.archive_type ? `${plan.archive_type.toUpperCase()} (safe inspection & extraction)` : "Regular file (no archive suffix detected)";
      el("plan-extract-row").classList.toggle("hidden", !plan.extraction_path);
      if (plan.extraction_path) el("plan-extract-path").textContent = plan.extraction_path;
      el("plan-overwrite-policy").textContent = plan.overwrite_policy;
      el("plan-command").textContent = plan.proposed_command;
      const notes = el("plan-safety-notes");
      notes.innerHTML = "";
      for (const note of plan.safety_notes || []) {
        const li = document.createElement("li");
        li.textContent = note;
        notes.appendChild(li);
      }
      approveCheckbox.checked = false;
      approvalGate.classList.toggle("hidden", plan.status !== "pending");
      executeBtn.disabled = true;
      if (plan.result) renderResult(plan.result); else resultCard.classList.add("hidden");
      renderPlansList();
    }

    async function refreshPlans() {
      try {
        const res = await fetch("/api/plans");
        if (!res.ok) return;
        const data = await res.json();
        sessionPlans = data.plans || [];
        if (activePlan) {
          const updated = sessionPlans.find((p) => p.plan_id === activePlan.plan_id);
          if (updated) activePlan = updated;
        }
        renderPlansList();
      } catch {}
    }

    fillDemoBtn.addEventListener("click", () => {
      urlInput.value = "https://github.com/octocat/Hello-World/archive/refs/heads/master.zip";
      dirInput.value = "/tmp/download-loop-app-smoke";
      overwriteInput.checked = false;
      clearError(formError);
    });

    approveCheckbox.addEventListener("change", () => {
      executeBtn.disabled = !approveCheckbox.checked || !activePlan || activePlan.status !== "pending";
    });

    planForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      clearError(formError);
      generateBtn.disabled = true;
      try {
        const res = await fetch("/api/plan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: urlInput.value.trim(), directory: dirInput.value.trim(), overwrite: overwriteInput.checked }),
        });
        const data = await res.json();
        if (!res.ok) { showError(formError, data.error || "Failed to generate plan."); return; }
        await refreshPlans();
        renderPlan(data.plan);
      } catch (err) {
        showError(formError, `Request failed: ${err.message}`);
      } finally {
        generateBtn.disabled = false;
      }
    });

    executeBtn.addEventListener("click", async () => {
      if (!activePlan || !approveCheckbox.checked) return;
      clearError(executeError);
      executeBtn.disabled = true;
      executeBtn.textContent = "Executing...";
      try {
        const res = await fetch("/api/execute", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ plan_id: activePlan.plan_id, approved: true }),
        });
        const data = await res.json();
        if (!res.ok) { showError(executeError, data.error || "Execution failed."); executeBtn.disabled = !approveCheckbox.checked; return; }
        const updatedPlan = { ...data.plan, result: data.result };
        await refreshPlans();
        renderPlan(updatedPlan);
      } catch (err) {
        showError(executeError, `Execution failed: ${err.message}`);
        executeBtn.disabled = !approveCheckbox.checked;
      } finally {
        executeBtn.textContent = "Approve and execute";
      }
    });

    refreshPlansBtn.addEventListener("click", refreshPlans);
    refreshPlans();
  })();
  </script>
</body>
</html>
"""


def make_handler(store: PlanStore):
    """Create a request handler bound to a specific PlanStore instance."""

    class DownloadLoopHandler(BaseHTTPRequestHandler):
        server_version = "DownloadLoopHTTP/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            if os.environ.get("DOWNLOAD_LOOP_QUIET") == "1":
                return
            super().log_message(format, *args)

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError as exc:
                raise ValidationError("Invalid Content-Length header.") from exc
            if length <= 0:
                raise ValidationError("Request body must be a JSON object.")
            if length > 1_048_576:
                raise ValidationError("Request body exceeds 1 MB limit.")
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValidationError(f"Malformed JSON payload: {exc}") from exc
            if not isinstance(data, dict):
                raise ValidationError("JSON payload must be an object.")
            return data

        def do_GET(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"status": "ok", "service": "download-loop"})
                return
            if path == "/api/plans":
                self._send_json(HTTPStatus.OK, {"plans": store.list_plans()})
                return
            if path in ("", "/", "/index.html"):
                body = INDEX_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found."})

        def do_POST(self) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/plan":
                self._handle_plan(entry_point="web")
                return
            if path in ("/api/trigger", "/webhook"):
                self._handle_plan(entry_point="webhook")
                return
            if path == "/api/execute":
                self._handle_execute()
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint '{path}'."})

        def _handle_plan(self, entry_point: str) -> None:
            try:
                payload = self._read_json_body()
                plan = store.create_plan(
                    payload.get("url", ""),
                    payload.get("directory", ""),
                    overwrite=bool(payload.get("overwrite", False)),
                    entry_point=entry_point,
                )
            except ValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            status = HTTPStatus.ACCEPTED if entry_point == "webhook" else HTTPStatus.OK
            body: dict[str, Any] = {"plan": plan.to_dict()}
            if entry_point == "webhook":
                body["message"] = (
                    "Plan prepared from webhook Trigger and is awaiting explicit human approval."
                )
                body["approval_required"] = True
            self._send_json(status, body)

        def _handle_execute(self) -> None:
            try:
                payload = self._read_json_body()
                plan_id = payload.get("plan_id")
                if not isinstance(plan_id, str) or not plan_id.strip():
                    raise ValidationError("A valid plan_id is required.")
                overwrite = payload.get("overwrite")
                if overwrite is not None and not isinstance(overwrite, bool):
                    raise ValidationError("overwrite must be a boolean if provided.")
                plan, result = store.execute_plan(
                    plan_id.strip(),
                    approved=payload.get("approved"),
                    overwrite=overwrite,
                )
            except ValidationError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except KeyError as exc:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": exc.args[0]})
                return
            except TimeoutError as exc:
                self._send_json(HTTPStatus.GONE, {"error": str(exc)})
                return
            except (RuntimeError, OverwriteError) as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc)})
                return
            except ArchiveSafetyError as exc:
                self._send_json(HTTPStatus.UNPROCESSABLE_ENTITY, {"error": str(exc)})
                return
            except DownloadError as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)})
                return

            self._send_json(
                HTTPStatus.OK, {"plan": plan.to_dict(), "result": result.to_dict()}
            )

    return DownloadLoopHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    ttl_seconds: int = DEFAULT_PLAN_TTL_SECONDS,
) -> tuple[ThreadingHTTPServer, PlanStore]:
    store = PlanStore(ttl_seconds=ttl_seconds)
    server = ThreadingHTTPServer((host, port), make_handler(store))
    return server, store


# ---------------------------------------------------------------------------
# CLI Entry Point (serve | run)
# ---------------------------------------------------------------------------


def _print_plan_human(plan: DownloadPlan) -> None:
    print(f"Plan ID:          {plan.plan_id}")
    print(f"Normalized URL:   {plan.normalized_url}")
    print(f"Destination Dir:  {plan.destination_directory}")
    print(f"Inferred File:    {plan.inferred_filename}")
    print(f"Destination Path: {plan.destination_path}")
    print(f"Archive Type:     {plan.archive_type or 'None (regular file)'}")
    if plan.extraction_path:
        print(f"Extraction Path:  {plan.extraction_path}")
    print(f"Proposed Command: {plan.proposed_command}")
    print(f"Overwrite Policy: {plan.overwrite_policy}")
    print("Safety Notes:")
    for note in plan.safety_notes:
        print(f"  - {note}")


def _print_result_human(result: ExecutionResult) -> None:
    print("\nExecution Complete")
    print(f"  Downloaded Path: {result.downloaded_path}")
    print(f"  Byte Count:      {result.byte_count:,} bytes")
    print(f"  Archive Type:    {result.archive_type or 'None'}")
    if result.extraction_path:
        print(f"  Extraction Path: {result.extraction_path}")
        print(f"  Extracted Files: {result.extracted_file_count}")
        for rel in result.extracted_files:
            print(f"    - {rel}")


def _run_server(host: str, port: int, plan_ttl: int) -> int:
    server, _store = create_server(host, port, ttl_seconds=plan_ttl)
    print(f"Download Loop listening on http://{host}:{port}")
    print("  UI:              GET  /")
    print("  Plan API:        POST /api/plan")
    print("  Execute API:     POST /api/execute")
    print("  Webhook Trigger: POST /api/trigger (or /webhook)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Download Loop server.")
    finally:
        server.server_close()
    return 0


def _run_cli(args: argparse.Namespace) -> int:
    try:
        plan = build_plan(
            args.url, args.directory, overwrite=args.overwrite, entry_point="cli"
        )
    except DownloadLoopError as exc:
        if args.as_json:
            print(json.dumps({"error": str(exc)}, indent=2))
        else:
            print(f"Validation error: {exc}", file=sys.stderr)
        return 2

    if args.plan_only:
        if args.as_json:
            print(json.dumps({"plan": plan.to_dict()}, indent=2))
        else:
            _print_plan_human(plan)
        return 0

    approved = args.approve
    if not approved:
        if args.as_json:
            print(
                json.dumps(
                    {
                        "plan": plan.to_dict(),
                        "error": "Approval required. Re-run with --approve to execute.",
                    },
                    indent=2,
                )
            )
            return 1
        _print_plan_human(plan)
        try:
            answer = input("\nApprove and execute this plan? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            print("Execution cancelled. No files were downloaded or modified.")
            return 1

    try:
        result = execute_plan(plan, approved=True, overwrite=args.overwrite)
    except DownloadLoopError as exc:
        if args.as_json:
            print(json.dumps({"plan": plan.to_dict(), "error": str(exc)}, indent=2))
        else:
            print(f"Execution failed: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps({"plan": plan.to_dict(), "result": result.to_dict()}, indent=2))
    else:
        _print_result_human(result)
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="download_loop_app.py",
        description="Single-file Download Loop web app, webhook Trigger, and CLI.",
    )
    sub = parser.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Run the web UI and webhook Trigger server.")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8080)
    serve_p.add_argument(
        "--plan-ttl",
        type=int,
        default=int(os.environ.get("PLAN_TTL_SECONDS", DEFAULT_PLAN_TTL_SECONDS)),
    )

    run_p = sub.add_parser("run", help="Run an approval-gated download via CLI.")
    run_p.add_argument("url", help="HTTP or HTTPS download URL.")
    run_p.add_argument("directory", help="Absolute destination directory.")
    run_p.add_argument("--overwrite", action="store_true")
    run_p.add_argument("--approve", action="store_true")
    run_p.add_argument("--plan-only", action="store_true")
    run_p.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(argv)
    if args.command == "run":
        return _run_cli(args)
    if args.command == "serve":
        return _run_server(args.host, args.port, args.plan_ttl)
    return _run_server(
        "127.0.0.1",
        8080,
        int(os.environ.get("PLAN_TTL_SECONDS", DEFAULT_PLAN_TTL_SECONDS)),
    )


if __name__ == "__main__":
    raise SystemExit(main())