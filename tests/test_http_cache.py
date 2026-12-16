import httpx
import pytest

from vulntracer.lookups.http_cache import Lookup, LookupFailed


def make(tmp_path, handler, **options):
    return Lookup(tmp_path, transport=httpx.MockTransport(handler), **options)


def test_repeated_questions_are_answered_from_the_cache(tmp_path):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"a": 1})

    assert make(tmp_path, handler)("https://x/1") == {"a": 1}
    assert make(tmp_path, handler)("https://x/1") == {"a": 1}
    assert len(calls) == 1


def test_old_answers_are_fetched_again(tmp_path):
    answers = iter([1, 2])
    lookup = make(
        tmp_path, lambda r: httpx.Response(200, json={"n": next(answers)}), max_age_seconds=-1
    )

    assert lookup("https://x/1") == {"n": 1}
    assert lookup("https://x/1") == {"n": 2}


def test_not_found_is_none(tmp_path):
    assert make(tmp_path, lambda r: httpx.Response(404))("https://x/1") is None


def test_server_errors_are_failures_and_are_not_cached(tmp_path):
    statuses = iter([503, 200])
    lookup = make(tmp_path, lambda r: httpx.Response(next(statuses), json={"ok": True}))

    with pytest.raises(LookupFailed):
        lookup("https://x/1")
    assert lookup("https://x/1") == {"ok": True}


def test_network_errors_are_failures(tmp_path):
    def handler(request):
        raise httpx.ConnectError("no internet")

    with pytest.raises(LookupFailed):
        make(tmp_path, handler)("https://x/1")


def test_a_corrupt_cache_file_is_ignored(tmp_path):
    lookup = make(tmp_path, lambda r: httpx.Response(200, json={"a": 1}))
    lookup("https://x/1")
    next(tmp_path.rglob("*.json")).write_text("{broken")

    assert lookup("https://x/1") == {"a": 1}
