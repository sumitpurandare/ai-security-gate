from pathlib import Path

from aisg.scanner import scan_path


ROOT = Path(__file__).resolve().parents[1]
VULNERABLE = ROOT / "benchmarks" / "rag_security" / "vulnerable"
SECURE = ROOT / "benchmarks" / "rag_security" / "secure"

EXPECTED_VULNERABLE = {
    "AISG-RAG-UNSAFE-DESERIALIZATION",
    "AISG-RAG-UNSCOPED-RETRIEVAL",
    "AISG-RAG-UNTRUSTED-SYSTEM-CONTEXT",
    "AISG-RAG-REMOTE-CODE-EXECUTION",
}


def _rag_ids(path: Path) -> set[str]:
    return {
        finding["rule_id"]
        for finding in scan_path(path)
        if finding["rule_id"].startswith("AISG-RAG-")
    }


def test_vulnerable_rag_fixture_detects_all_expected_rules():
    actual = _rag_ids(VULNERABLE)
    assert EXPECTED_VULNERABLE <= actual


def test_secure_rag_fixture_has_no_rag_findings():
    assert _rag_ids(SECURE) == set()


def test_rag_benchmark_precision_and_recall_are_perfect_for_declared_corpus():
    # Four labelled vulnerable cases and four labelled secure negatives.
    actual_vulnerable = _rag_ids(VULNERABLE)
    actual_secure = _rag_ids(SECURE)

    true_positives = len(EXPECTED_VULNERABLE & actual_vulnerable)
    false_negatives = len(EXPECTED_VULNERABLE - actual_vulnerable)
    false_positives = len(actual_secure)

    precision = true_positives / (true_positives + false_positives) if true_positives + false_positives else 1.0
    recall = true_positives / (true_positives + false_negatives) if true_positives + false_negatives else 1.0

    assert false_positives == 0
    assert precision == 1.0
    assert recall == 1.0
