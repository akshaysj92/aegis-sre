from pathlib import Path

from aegis.rag import RunbookRAG

RUNBOOKS_DIR = Path(__file__).resolve().parents[1] / "runbooks"


def test_rag_retrieves_oomkill_runbook_first() -> None:
    rag = RunbookRAG.from_directory(RUNBOOKS_DIR)
    hits = rag.retrieve("inventory-service OOMKilled exit code 137 heap memory limit", top_k=2)
    assert hits
    assert hits[0].doc_id == "rb-oomkill-memory-leak"


def test_rag_retrieves_db_pool_runbook_first() -> None:
    rag = RunbookRAG.from_directory(RUNBOOKS_DIR)
    hits = rag.retrieve("PgBouncer SQLSTATE 53300 connection pool exhausted", top_k=2)
    assert hits
    assert hits[0].doc_id == "rb-db-connection-exhaustion"
