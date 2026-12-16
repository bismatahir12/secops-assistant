"""
Retrieval over the user's uploaded security documents.

Uses BM25 (lexical ranking) over document chunks stored in the database. For
runbooks full of precise terms ("sshd", "T1110", "vssadmin") lexical ranking works
well, needs no model download and is fully deterministic. The Retriever surface
(`rank`) is small on purpose so it can be swapped for pgvector/Qdrant embeddings.
"""
from __future__ import annotations

import math
import re
import uuid
from collections import Counter
from dataclasses import dataclass
from io import BytesIO

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.document import Document, DocumentChunk

TOKEN = re.compile(r"[a-z0-9_.\-]+")
STOP = {
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "is", "are", "was", "were", "be", "it",
    "this", "that", "with", "as", "by", "at", "from", "if", "then", "than", "so", "do", "does", "how", "what",
}
CHUNK_TARGET = 900
CHUNK_MAX = 1400


def tokenize(text: str) -> list[str]:
    toks = []
    for t in TOKEN.findall(text.lower()):
        t = t.strip(".-")
        if t and t not in STOP:
            toks.append(t)
            if "." in t or "-" in t:  # also index sub-parts of e.g. t1110.001, brute-force
                toks.extend(p for p in re.split(r"[.\-]", t) if p and p not in STOP)
    return toks


def chunk_text(text: str) -> list[str]:
    """Split on blank lines / headings, then pack paragraphs up to ~CHUNK_TARGET chars."""
    text = text.replace("\r\n", "\n").strip()
    if not text:
        return []
    blocks = [b.strip() for b in re.split(r"\n\s*\n", text) if b.strip()]
    chunks: list[str] = []
    cur = ""
    current_heading = ""
    for block in blocks:
        if block.startswith("#"):
            current_heading = block.splitlines()[0].lstrip("# ").strip()
        # hard-split very long blocks
        parts = [block[i:i + CHUNK_MAX] for i in range(0, len(block), CHUNK_MAX)] if len(block) > CHUNK_MAX else [block]
        for part in parts:
            if cur and len(cur) + len(part) > CHUNK_TARGET:
                chunks.append(cur.strip())
                # carry the section heading so each chunk is self-describing
                cur = (f"[{current_heading}]\n" if current_heading and not part.startswith("#") else "")
            cur += part + "\n\n"
    if cur.strip():
        chunks.append(cur.strip())
    return chunks


def extract_text(filename: str, data: bytes) -> str:
    name = filename.lower()
    if name.endswith(".pdf"):
        from pypdf import PdfReader

        reader = PdfReader(BytesIO(data))
        return "\n\n".join((page.extract_text() or "") for page in reader.pages)
    if name.endswith((".txt", ".md", ".markdown", ".log", ".rst")):
        return data.decode("utf-8", errors="replace")
    raise ValueError("Unsupported file type. Upload .md, .txt or .pdf")


@dataclass
class Hit:
    chunk_id: uuid.UUID
    document_id: uuid.UUID
    document: str
    score: float
    text: str


def bm25_rank(query: str, corpus: list[tuple[object, list[str]]], k1: float = 1.5, b: float = 0.75) -> list[tuple[object, float]]:
    q = tokenize(query)
    if not q or not corpus:
        return []
    n = len(corpus)
    avgdl = sum(len(t) for _, t in corpus) / n or 1
    df: Counter = Counter()
    for _, toks in corpus:
        for term in set(toks):
            df[term] += 1
    scores = []
    for key, toks in corpus:
        tf = Counter(toks)
        dl = len(toks) or 1
        s = 0.0
        for term in set(q):
            if term not in tf:
                continue
            idf = math.log(1 + (n - df[term] + 0.5) / (df[term] + 0.5))
            s += idf * (tf[term] * (k1 + 1)) / (tf[term] + k1 * (1 - b + b * dl / avgdl))
        if s > 0:
            scores.append((key, s))
    scores.sort(key=lambda x: -x[1])
    return scores


async def ingest_document(db: AsyncSession, owner_id: uuid.UUID, filename: str, data: bytes) -> Document:
    text = extract_text(filename, data)
    chunks = chunk_text(text)
    if not chunks:
        raise ValueError("The document has no extractable text")
    doc = Document(owner_id=owner_id, filename=filename, size_bytes=len(data), chunk_count=len(chunks))
    db.add(doc)
    await db.flush()
    for i, c in enumerate(chunks):
        db.add(DocumentChunk(document_id=doc.id, owner_id=owner_id, idx=i, text=c))
    await db.commit()
    await db.refresh(doc)
    return doc


async def search(db: AsyncSession, owner_id: uuid.UUID, query: str, top_k: int = 4) -> list[Hit]:
    rows = (await db.execute(
        select(DocumentChunk, Document.filename)
        .join(Document, Document.id == DocumentChunk.document_id)
        .where(DocumentChunk.owner_id == owner_id)
    )).all()
    if not rows:
        return []
    by_id = {c.id: (c, fn) for c, fn in rows}
    corpus = [(c.id, tokenize(c.text + " " + fn)) for c, fn in rows]
    ranked = bm25_rank(query, corpus)[:top_k]
    hits = []
    for cid, score in ranked:
        c, fn = by_id[cid]
        hits.append(Hit(c.id, c.document_id, fn, round(score, 3), c.text))
    return hits
