import pytest

from app.services import rag, threat_intel


def test_chunking_keeps_heading_context_and_size():
    text = "# Title\n\n" + "\n\n".join(f"Paragraph {i} " + "word " * 80 for i in range(10))
    chunks = rag.chunk_text(text)
    assert len(chunks) > 1 and all(len(c) < 2000 for c in chunks)


def test_bm25_ranks_relevant_chunk_first():
    corpus = [("a", rag.tokenize("block the ssh brute force source ip with fail2ban")),
              ("b", rag.tokenize("restore backups after ransomware encryption")),
              ("c", rag.tokenize("phishing email header analysis"))]
    ranked = rag.bm25_rank("ssh failed password brute force", corpus)
    assert ranked[0][0] == "a"
    assert rag.bm25_rank("zzzz", corpus) == []


async def test_threat_intel_internal_known_unknown():
    assert (await threat_intel.lookup("10.0.0.5"))["reputation"] == "internal"
    bad = await threat_intel.lookup("203.0.113.45")
    assert bad["reputation"] == "malicious" and "ssh-bruteforce" in bad["tags"]
    assert (await threat_intel.lookup("EVIL-updates.example"))["reputation"] == "malicious"
    unk = await threat_intel.lookup("198.51.100.77")
    assert unk["reputation"] == "unknown" and "not proof" in unk["note"]


async def test_upload_search_ask_and_isolation(client, auth, other_auth, runbooks):
    r = await client.get("/documents", headers=auth)
    assert {d["filename"] for d in r.json()} == {"ssh-brute-force.md", "web-application-attack.md"}

    r = await client.post("/documents/ask", json={"question": "How do I contain an SSH brute force attack?"}, headers=auth)
    body = r.json()
    assert r.status_code == 200 and body["sources"][0]["document"] == "ssh-brute-force.md"
    assert "fail2ban" in body["answer"]

    # another tenant sees nothing of this
    assert (await client.get("/documents", headers=other_auth)).json() == []
    r = await client.post("/documents/ask", json={"question": "SSH brute force containment"}, headers=other_auth)
    assert r.json()["sources"] == [] and "couldn't find" in r.json()["answer"]


async def test_upload_rejects_bad_type_and_empty(client, auth):
    r = await client.post("/documents", files={"file": ("x.exe", b"MZ", "application/octet-stream")}, headers=auth)
    assert r.status_code == 422
    r = await client.post("/documents", files={"file": ("empty.md", b"   ", "text/markdown")}, headers=auth)
    assert r.status_code == 422


async def test_delete_document(client, auth, runbooks):
    docs = (await client.get("/documents", headers=auth)).json()
    assert (await client.delete(f"/documents/{docs[0]['id']}", headers=auth)).status_code == 204
    assert len((await client.get("/documents", headers=auth)).json()) == 1
