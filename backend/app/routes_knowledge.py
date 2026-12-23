import hashlib
from io import BytesIO

from fastapi import (
    APIRouter,
    Depends,
    File,
    HTTPException,
    Request,
    UploadFile,
)
from sqlalchemy.orm import Session
from pypdf import PdfReader

from .database import get_db
from .deps import require_admin
from . import audit
from .rag.chunking import chunk_text
from .rag.store import upsert_org_chunks


router = APIRouter()

MAX_FILE_SIZE = 5 * 1024 * 1024
MAX_TEXT_LENGTH = 600_000
MAX_PDF_PAGES = 100

ALLOWED_EXTENSIONS = {".txt", ".md", ".pdf"}


@router.post("/knowledge/documents")
def upload_knowledge_document(
    request: Request,
    file: UploadFile = File(...),
    user=Depends(require_admin),
    db: Session = Depends(get_db),
):
    # Validate filename and extension.
    filename = (file.filename or "").replace("\\", "/").split("/")[-1]
    extension = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""

    if not filename or f".{extension}" not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Only .txt, .md, and .pdf files are supported."
        )

    # Read at most the allowed size plus one byte.
    content = file.file.read(MAX_FILE_SIZE + 1)

    if not content:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is empty."
        )

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="File exceeds the 5 MB upload limit."
        )

    # Extract document text.
    try:
        if extension in {"txt", "md"}:
            text = content.decode("utf-8-sig")

        else:
            reader = PdfReader(BytesIO(content), strict=False)

            if reader.is_encrypted:
                raise HTTPException(
                    status_code=400,
                    detail="Encrypted PDF files are not supported."
                )

            if len(reader.pages) > MAX_PDF_PAGES:
                raise HTTPException(
                    status_code=400,
                    detail="PDF exceeds the 100-page limit."
                )

            text = "\n\n".join(
                page.extract_text() or ""
                for page in reader.pages
            )

    except HTTPException:
        raise

    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail="Unable to read the uploaded document."
        ) from exc

    text = text.strip()

    if not text:
        raise HTTPException(
            status_code=400,
            detail="No readable text was found in the document."
        )

    if len(text) > MAX_TEXT_LENGTH:
        raise HTTPException(
            status_code=413,
            detail="Extracted document text exceeds the allowed limit."
        )

    # Split the document into reusable RAG chunks.
    pieces = chunk_text(text)

    if not pieces:
        raise HTTPException(
            status_code=400,
            detail="Document did not produce any usable chunks."
        )

    # Derive organization identity exclusively from authentication.
    org_id = int(user.org_id)

    if org_id <= 0:
        raise HTTPException(
            status_code=403,
            detail="Invalid organization context."
        )

    # Stable document fingerprint makes repeated uploads idempotent.
    fingerprint = hashlib.sha256(content).hexdigest()

    chunks = [
        {
            "key": f"{fingerprint}-{index}",
            "source": "organization_document",
            "text": piece,
            "meta": {
                "kind": "org_document",
                "title": filename.rsplit(".", 1)[0],
                "filename": filename,
            },
        }
        for index, piece in enumerate(pieces)
    ]

    # Store only in the organization-specific Qdrant collection.
    try:
        upsert_org_chunks(
            org_id=org_id,
            chunks=chunks,
        )

    except Exception as exc:
        db.rollback()

        raise HTTPException(
            status_code=503,
            detail="Organization knowledge storage failed."
        ) from exc

    # Record the successful upload in the audit log.
    try:
        audit.log(
            db=db,
            org_id=org_id,
            user_id=user.id,
            action="organization_knowledge_uploaded",
            resource="org_knowledge",
            detail={
                "filename": filename,
                "size_bytes": len(content),
                "chunks": len(chunks),
            },
            ip=request.client.host if request.client else None,
        )

        db.commit()

    except Exception as exc:
        db.rollback()

        raise HTTPException(
            status_code=500,
            detail=(
                "Document was stored, but its audit record "
                "could not be committed."
            )
        ) from exc

    return {
        "message": "Organization document uploaded successfully.",
        "filename": filename,
        "chunks_created": len(chunks),
    }