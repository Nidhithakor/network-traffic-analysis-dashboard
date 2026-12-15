"""FastAPI service for uploading and analyzing PCAP/PCAPNG captures."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Annotated

from fastapi import FastAPI, File, HTTPException, Query, UploadFile, status
from fastapi.middleware.cors import CORSMiddleware

from app.analyzer import CaptureParseError, analyze_pcap_file

MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(25 * 1024 * 1024)))  # 25 MB default
ALLOWED_EXTENSIONS = {".pcap", ".pcapng"}

# Classic PCAP magic numbers (little-endian, big-endian, nanosecond variants)
# and PCAPNG Section Header Block magic (0x0A0D0D0A)
PCAP_MAGIC_PREFIXES = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
)

app = FastAPI(
    title="Network Traffic Analysis & Anomaly Detection API",
    version="0.3.0",
    description="Deterministic PCAP/PCAPNG analysis and investigation observations API.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def _has_valid_magic(header: bytes) -> bool:
    return any(header.startswith(prefix) for prefix in PCAP_MAGIC_PREFIXES)


@app.get("/api/health")
def health_check() -> dict[str, object]:
    """Return service status and upload constraints."""
    return {
        "status": "ok",
        "max_upload_bytes": MAX_UPLOAD_BYTES,
        "allowed_extensions": sorted(ALLOWED_EXTENSIONS),
    }


@app.post("/api/analyze")
async def analyze_capture(
    file: Annotated[UploadFile, File(description="PCAP or PCAPNG capture file")],
    protocol: Annotated[str | None, Query(description="Filter by protocol (e.g., TCP, UDP, DNS, HTTP, ICMP)")] = None,
    ip: Annotated[str | None, Query(description="Filter by source or destination IPv4 address")] = None,
    port: Annotated[int | None, Query(ge=0, le=65535, description="Filter by source or destination port")] = None,
    start_time: Annotated[float | None, Query(description="Minimum Unix epoch timestamp")] = None,
    end_time: Annotated[float | None, Query(description="Maximum Unix epoch timestamp")] = None,
) -> dict[str, object]:
    """Validate and analyze an uploaded PCAP/PCAPNG file without persisting raw captures."""
    filename = file.filename or ""
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=f"Unsupported file extension '{ext or 'none'}'. Allowed types: .pcap, .pcapng.",
        )

    total_read = 0
    header_checked = False
    temp_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
            temp_path = Path(tmp.name)
            while True:
                chunk = await file.read(65536)
                if not chunk:
                    break

                if not header_checked:
                    if not _has_valid_magic(chunk):
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail="File header does not match a valid PCAP or PCAPNG capture format.",
                        )
                    header_checked = True

                total_read += len(chunk)
                if total_read > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"Capture exceeds maximum allowed size of {MAX_UPLOAD_BYTES} bytes.",
                    )

                tmp.write(chunk)

        if total_read == 0 or not header_checked:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded capture file is empty.",
            )

        report = analyze_pcap_file(
            temp_path,
            protocol=protocol,
            ip=ip,
            port=port,
            start_time=start_time,
            end_time=end_time,
        )
        report["metadata"] = {
            "original_filename": Path(filename).name,
            "size_bytes": total_read,
            "analysis_scope": "Observations for investigation only; not proof of an attack.",
        }
        return report

    except CaptureParseError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Malformed or unreadable capture file: {exc}",
        ) from exc
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unexpected error while analyzing capture file.",
        ) from exc
    finally:
        await file.close()
        if temp_path is not None and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass