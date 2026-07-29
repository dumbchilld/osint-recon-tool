"""
Public metadata extraction.

Scans a small set of publicly linked documents/images from the target's own
site (discovered via simple crawling of the homepage) and extracts embedded
metadata (author names, software versions, GPS tags on images, internal
usernames left in document properties, etc).

Requires: pip install requests beautifulsoup4 pypdf exifread pillow
"""

import io
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin

DOC_EXTENSIONS = (".pdf", ".docx", ".xlsx", ".pptx")
IMAGE_EXTENSIONS = (".jpg", ".jpeg", ".png", ".tiff")


def find_public_files(base_url: str, max_files: int = 5, timeout: int = 10) -> list:
    """Crawl a single page for linked documents/images. Intentionally shallow (homepage only)."""
    try:
        resp = requests.get(base_url, timeout=timeout, headers={"User-Agent": "osint-tool/1.0"})
        resp.raise_for_status()
    except Exception:
        return []

    soup = BeautifulSoup(resp.text, "html.parser")
    found = []
    for tag in soup.find_all(["a", "img"]):
        href = tag.get("href") or tag.get("src")
        if not href:
            continue
        full_url = urljoin(base_url, href)
        if full_url.lower().endswith(DOC_EXTENSIONS + IMAGE_EXTENSIONS):
            found.append(full_url)
        if len(found) >= max_files:
            break
    return found


def extract_metadata(domain: str, max_files: int = 5, timeout: int = 10) -> dict:
    base_url = f"https://{domain}"
    files = find_public_files(base_url, max_files=max_files, timeout=timeout)

    if not files:
        return {"files_checked": 0, "results": [], "note": "no public documents/images found on homepage"}

    results = [_extract_one(url, timeout=timeout) for url in files]
    return {"files_checked": len(files), "results": results}


def _extract_one(url: str, timeout: int) -> dict:
    entry = {"url": url, "metadata": {}, "error": None}
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": "osint-tool/1.0"})
        resp.raise_for_status()
        content = resp.content
    except Exception as e:
        entry["error"] = str(e)
        return entry

    lower = url.lower()
    try:
        if lower.endswith(".pdf"):
            entry["metadata"] = _extract_pdf_metadata(content)
        elif lower.endswith((".jpg", ".jpeg", ".tiff")):
            entry["metadata"] = _extract_image_metadata(content)
        elif lower.endswith(".png"):
            entry["metadata"] = {"note": "PNG EXIF is rare; skipped in v1"}
        else:
            entry["metadata"] = {"note": "metadata extraction not implemented for this file type"}
    except Exception as e:
        entry["error"] = str(e)

    return entry


def _extract_pdf_metadata(content: bytes) -> dict:
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(content))
    info = reader.metadata or {}
    return {str(k): str(v) for k, v in info.items()}


def _extract_image_metadata(content: bytes) -> dict:
    import exifread
    tags = exifread.process_file(io.BytesIO(content), details=False)
    return {str(k): str(v) for k, v in tags.items()}