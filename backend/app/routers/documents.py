import uuid

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.document import Document, DocumentChunk
from app.models.user import User
from app.schemas.document import AskRequest, AskResponse, DocumentRead, Source
from app.services import qa, rag
from app.services.llm import LLMError, RuleBasedClient, get_llm

router = APIRouter(prefix="/documents", tags=["documents (RAG)"])


@router.post("", response_model=DocumentRead, status_code=201)
async def upload_document(file: UploadFile = File(...), user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Upload a runbook/policy (.md, .txt, .pdf). It is chunked and becomes searchable by you and the agent."""
    data = await file.read(settings.max_upload_bytes + 1)
    if len(data) > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail=f"File too large (max {settings.max_upload_bytes // 1000} KB)")
    try:
        return await rag.ingest_document(db, user.id, (file.filename or "document.txt")[:255], data)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e))
    except Exception:
        raise HTTPException(status_code=422, detail="Could not read this file")


@router.get("", response_model=list[DocumentRead])
async def list_documents(user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    rows = await db.execute(select(Document).where(Document.owner_id == user.id).order_by(Document.created_at.desc()))
    return list(rows.scalars().all())


@router.delete("/{document_id}", status_code=204)
async def delete_document(document_id: uuid.UUID, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    doc = await db.get(Document, document_id)
    if doc is None or doc.owner_id != user.id:
        raise HTTPException(status_code=404, detail="Document not found")
    await db.execute(delete(DocumentChunk).where(DocumentChunk.document_id == doc.id))
    await db.delete(doc)
    await db.commit()


@router.post("/ask", response_model=AskResponse)
async def ask(payload: AskRequest, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    """Ask a question; the answer is grounded in (and cites) your uploaded documents."""
    hits = await rag.search(db, user.id, payload.question, payload.top_k)
    try:
        llm = get_llm()
    except LLMError:
        llm = RuleBasedClient()
    text, model = await qa.answer(llm, payload.question, hits)
    return AskResponse(answer=text, model=model, sources=[
        Source(chunk_id=h.chunk_id, document=h.document, score=h.score, text=h.text) for h in hits])
