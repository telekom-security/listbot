from __future__ import annotations

import bz2
import http.client
import json
import os
import stat
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

import pytest

from listbot.feeds import APPROVED_FEED_USAGE_CLASSES, APPROVED_IPREP_TAGS, FEED_NOTICES, Feed, IPREP_FEEDS
from listbot.config import enabled_iprep_feeds, load_run_config
from listbot import generators
from listbot.generators import (
    BuildResult,
    FeedStat,
    USER_AGENT,
    build_iprep_map,
    copy_compressed_output,
    evaluate_thresholds,
    fetch_url,
    run_all,
    write_notice_file,
    write_translation_map,
)


def test_user_agent_is_generic() -> None:
    assert USER_AGENT.startswith("curl/")
    assert "listbot" not in USER_AGENT.lower()


def test_all_iprep_feeds_have_notice_metadata() -> None:
    assert {feed.name for feed in IPREP_FEEDS} <= set(FEED_NOTICES)


def test_default_iprep_tags_use_approved_analyst_vocabulary() -> None:
    assert {feed.tag for feed in IPREP_FEEDS} <= APPROVED_IPREP_TAGS


def test_default_iprep_feeds_use_approved_usage_classes() -> None:
    assert {feed.usage_class for feed in IPREP_FEEDS} <= APPROVED_FEED_USAGE_CLASSES


def test_removed_overbroad_tags_are_not_default_vocabulary() -> None:
    removed_tags = {"known attacker", "ssh attacker"}

    assert APPROVED_IPREP_TAGS.isdisjoint(removed_tags)
    assert {feed.tag for feed in IPREP_FEEDS}.isdisjoint(removed_tags)


def test_spamlist_is_not_a_default_feed() -> None:
    assert "spamlist" not in {feed.name for feed in IPREP_FEEDS}


def test_direct_blocklist_is_replaced_by_firehol_blocklist_de() -> None:
    feed_names = {feed.name for feed in IPREP_FEEDS}

    assert "blocklist" not in feed_names
    assert "firehol_blocklist_de" in feed_names


def test_firehol_anonymous_is_last_default_feed() -> None:
    assert IPREP_FEEDS[-1].name == "firehol_anonymous"


def test_analyst_facing_feed_tags_are_explicit() -> None:
    expected_tags = {
        "feodotracker": "botnet C2",
        "threatfox_ip_port_recent": "malware infra",
        "neo23x0_c2": "C2 server",
        "cybercrime_tracker": "malware infra",
        "firehol_webclient": "malware infra",
        "firehol_dshield": "scan source",
        "dshield": "scan source",
        "firehol_blocklist_de_apache": "web attacker",
        "firehol_blocklist_de_bots": "bot activity",
        "firehol_blocklist_de_ftp": "ftp abuse",
        "firehol_blocklist_de_imap": "mail abuse",
        "firehol_blocklist_de_mail": "mail abuse",
        "firehol_blocklist_de_sip": "sip abuse",
        "firehol_blocklist_de_ssh": "ssh abuse",
        "firehol_blocklist_de": "service abuse",
        "cinsscore": "bad reputation",
        "binary_defense_banlist": "bad reputation",
        "firehol_php_commenters_30d": "comment spam",
        "firehol_php_dictionary_30d": "web scanner",
        "firehol_php_harvesters_30d": "web harvester",
        "firehol_php_spammers_30d": "form spammer",
        "firehol_stopforumspam_30d": "forum spammer",
        "firehol_stopforumspam_toxic": "spam network",
        "firehol_abusers_30d": "web abuse",
        "myip": "web blacklist",
        "botvrij": "threat IOC",
        "turris": "service abuse",
        "greensnow": "attack source",
        "rutgers": "attack source",
        "netapi_honeypot": "attack source",
        "tor_bulk_exit": "tor exit",
        "tor_exit_addresses": "tor exit",
        "firehol_dm_tor": "tor exit",
        "monosans_proxies": "open proxy",
        "iplocate_proxies": "open proxy",
        "btc_nodes": "bitcoin node",
        "firehol_socks_proxy": "open proxy",
        "firehol_sslproxies": "open proxy",
        "spys": "open proxy",
        "firehol_anonymous": "anonymizer",
    }
    actual_tags = {feed.name: feed.tag for feed in IPREP_FEEDS}

    for name, tag in expected_tags.items():
        assert actual_tags[name] == tag


def test_feed_usage_classes_are_conservative() -> None:
    actual_usage_classes = {feed.name: feed.usage_class for feed in IPREP_FEEDS}
    unrestricted = {
        "feodotracker",
        "maltrail_mass_scanner",
        "ipsum_level3",
        "netapi_honeypot",
        "monosans_proxies",
    }
    non_commercial = {
        "firehol_dshield",
        "dshield",
        "bitwire_outbound",
        "turris",
    }
    restricted = {"binary_defense_banlist"}

    assert {name for name, usage in actual_usage_classes.items() if usage == "unrestricted"} == unrestricted
    assert {name for name, usage in actual_usage_classes.items() if usage == "non_commercial"} == non_commercial
    assert {name for name, usage in actual_usage_classes.items() if usage == "restricted"} == restricted
    assert {name for name, usage in actual_usage_classes.items() if usage == "unknown"} == (
        set(actual_usage_classes) - unrestricted - non_commercial - restricted
    )


def test_write_translation_map_uses_legacy_scalar_format(tmp_path) -> None:
    output = tmp_path / "sample.yaml"

    compressed = write_translation_map(
        {
            "2.2.2.2": "attack source",
            "1.1.1.1": "bad reputation",
        },
        output,
    )

    expected = '"1.1.1.1": "bad reputation"\n"2.2.2.2": "attack source"\n'
    assert output.read_text(encoding="utf-8") == expected
    assert bz2.decompress(compressed.read_bytes()).decode("utf-8") == expected


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def strict_umask():
    previous = os.umask(0o077)
    yield
    os.umask(previous)


def test_write_translation_map_sets_default_mode_despite_umask(tmp_path, strict_umask) -> None:
    output = tmp_path / "sample.yaml"

    compressed = write_translation_map({"1.1.1.1": "bad reputation"}, output)

    assert _mode(output) == 0o644
    assert _mode(compressed) == 0o644


def test_write_translation_map_uses_configured_mode(tmp_path) -> None:
    output = tmp_path / "sample.yaml"

    compressed = write_translation_map({"1.1.1.1": "bad reputation"}, output, file_mode=0o600)

    assert _mode(output) == 0o600
    assert _mode(compressed) == 0o600


def test_write_notice_file_and_bz2_copy_use_file_mode(tmp_path, strict_umask) -> None:
    result = _write_bz2_result(tmp_path / "out", "cve.yaml", 1, b"payload")

    notice = write_notice_file(tmp_path / "out", [result], file_mode=0o640)
    copied = copy_compressed_output(result, tmp_path / "pub", file_mode=0o640)

    assert _mode(notice) == 0o640
    assert _mode(copied) == 0o640


def test_chmod_failure_warns_and_still_writes(tmp_path, monkeypatch) -> None:
    def refuse_chmod(self, mode, **_kwargs):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(Path, "chmod", refuse_chmod)
    output = tmp_path / "sample.yaml"
    warnings: list[str] = []

    compressed = write_translation_map({"1.1.1.1": "bad reputation"}, output, warnings=warnings)

    assert output.exists()
    assert compressed.exists()
    assert not list(tmp_path.glob("*.tmp"))
    assert warnings == [
        f"Could not set mode 0644 on {output}: Operation not permitted",
        f"Could not set mode 0644 on {compressed}: Operation not permitted",
    ]


def test_build_iprep_map_collects_chmod_warnings(tmp_path, monkeypatch) -> None:
    now = datetime(2026, 6, 20, 12, 0, tzinfo=timezone.utc)
    feeds = (Feed("first", "https://example.test/first.txt", "bad reputation"),)
    monkeypatch.setattr(generators, "fetch_url", lambda url, **_kwargs: (b"8.8.8.8\n", url, 200, now))

    def refuse_chmod(self, mode, **_kwargs):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(Path, "chmod", refuse_chmod)

    result = build_iprep_map(tmp_path / "out", feeds=feeds, cache_enabled=False, bz2_dir=tmp_path / "pub")

    assert len(result.warnings) == 4
    assert any(str(tmp_path / "out" / "NOTICE") in warning for warning in result.warnings)
    assert any(str(tmp_path / "pub" / "iprep.yaml.bz2") in warning for warning in result.warnings)


def test_run_all_logs_warnings_without_failing(tmp_path, monkeypatch) -> None:
    def fake(output_dir: Path, **_kwargs) -> tuple[BuildResult, BuildResult]:
        cve, iprep = _fake_successful_build_all_maps(output_dir)
        cve.warnings.append("Could not set mode 0644 on NOTICE: Operation not permitted")
        return cve, iprep

    monkeypatch.setattr(generators, "build_all_maps", fake)

    _cve, _iprep, message, ok = run_all(tmp_path, logging_enabled=True)

    assert ok is True
    assert "Warning: Could not set mode 0644 on NOTICE: Operation not permitted" in message
    assert "Warning: Could not set mode" in (tmp_path / "run.log").read_text(encoding="utf-8")


def test_write_translation_map_escapes_control_characters(tmp_path) -> None:
    output = tmp_path / "sample.yaml"

    write_translation_map(
        {
            "key\nwith\tcontrol": 'value\r\x01quote"backslash\\',
        },
        output,
    )

    text = output.read_text(encoding="utf-8")
    assert text.count("\n") == 1
    assert "\t" not in text
    assert "\r" not in text
    assert "\x01" not in text
    assert '"key\\nwith\\tcontrol":' in text
    assert 'value\\r\\x01quote\\"backslash\\\\' in text


def test_fetch_url_uses_valid_cache(tmp_path, monkeypatch) -> None:
    calls = 0

    def fake_urlopen(_request, timeout):
        nonlocal calls
        calls += 1
        return _FakeResponse(b"fresh", "https://example.test/feed.txt", 200)

    monkeypatch.setattr(generators, "_open_url", fake_urlopen)
    first = fetch_url(
        "https://example.test/feed.txt",
        cache_identity="feed",
        cache_dir=tmp_path / "cache",
        cache_max_age="1d",
    )
    second = fetch_url(
        "https://example.test/feed.txt",
        cache_identity="feed",
        cache_dir=tmp_path / "cache",
        cache_max_age="1d",
    )

    assert first[0] == b"fresh"
    assert second[0] == b"fresh"
    assert calls == 1


def test_fetch_url_deletes_expired_cache_before_refresh(tmp_path, monkeypatch) -> None:
    payloads = [b"new", b"old"]

    def fake_urlopen(_request, timeout):
        return _FakeResponse(payloads.pop(), "https://example.test/feed.txt", 200)

    cache_dir = tmp_path / "cache"
    monkeypatch.setattr(generators, "_open_url", fake_urlopen)
    assert fetch_url("https://example.test/feed.txt", cache_identity="feed", cache_dir=cache_dir)[0] == b"old"
    _age_cache_entry(cache_dir, "2000-01-01T00:00:00Z")

    assert fetch_url("https://example.test/feed.txt", cache_identity="feed", cache_dir=cache_dir)[0] == b"new"


def test_fetch_url_does_not_use_stale_cache_after_refresh_failure(tmp_path, monkeypatch) -> None:
    def fake_urlopen(_request, timeout):
        return _FakeResponse(b"old", "https://example.test/feed.txt", 200)

    cache_dir = tmp_path / "cache"
    monkeypatch.setattr(generators, "_open_url", fake_urlopen)
    assert fetch_url("https://example.test/feed.txt", cache_identity="feed", cache_dir=cache_dir)[0] == b"old"
    _age_cache_entry(cache_dir, "2000-01-01T00:00:00Z")

    def failing_urlopen(_request, timeout):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(generators, "_open_url", failing_urlopen)
    with pytest.raises(urllib.error.URLError):
        fetch_url("https://example.test/feed.txt", cache_identity="feed", cache_dir=cache_dir)

    assert not list(cache_dir.glob("*.raw"))
    assert not list(cache_dir.glob("*.json"))


def test_fetch_url_recovers_from_corrupt_cache_metadata(tmp_path, monkeypatch) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    payload_path, metadata_path = generators._cache_paths(cache_dir, "feed", "https://example.test/feed.txt")
    payload_path.write_bytes(b"cached")
    metadata_path.write_text("{not json", encoding="utf-8")
    calls = 0

    def fake_urlopen(_request, timeout):
        nonlocal calls
        calls += 1
        return _FakeResponse(b"fresh", "https://example.test/feed.txt", 200)

    monkeypatch.setattr(generators, "_open_url", fake_urlopen)

    payload, _final_url, _status, _retrieved_at = fetch_url(
        "https://example.test/feed.txt",
        cache_identity="feed",
        cache_dir=cache_dir,
        cache_max_age="1d",
    )

    assert payload == b"fresh"
    assert calls == 1
    assert payload_path.read_bytes() == b"fresh"
    assert json.loads(metadata_path.read_text(encoding="utf-8"))["status"] == 200


def test_cache_paths_preserve_dotted_identity_and_digest() -> None:
    raw_path, metadata_path = generators._cache_paths(
        Path("cache"),
        "blocklist.de",
        "https://example.test/feed.txt",
    )

    assert raw_path.name.startswith("blocklist.de-")
    assert raw_path.name.endswith(".raw")
    assert metadata_path.name == f"{raw_path.stem}.json"


def test_threatfox_without_key_is_skipped_without_request(tmp_path, monkeypatch) -> None:
    feed = next(feed for feed in IPREP_FEEDS if feed.name == "threatfox_ip_port_recent")

    def unexpected_request(*args, **kwargs):
        raise AssertionError("ThreatFox must not be requested without a key")

    monkeypatch.setattr(generators, "_open_url", unexpected_request)
    result = build_iprep_map(tmp_path, feeds=(feed,), cache_enabled=False)

    assert result.count == 0
    assert result.stats[0].status == "skipped"
    assert "key" in result.stats[0].error.lower()
    assert "skipped" in result.notice_output.read_text(encoding="utf-8")


def test_threatfox_uses_authenticated_api_and_extracts_only_ip_port_iocs(tmp_path, monkeypatch) -> None:
    feed = next(feed for feed in IPREP_FEEDS if feed.name == "threatfox_ip_port_recent")
    response = {
        "query_status": "ok",
        "data": [
            {"ioc_type": "ip:port", "ioc": "8.8.8.8:443"},
            {"ioc_type": "ip:port", "ioc": "1.1.1.1:80"},
            {"ioc_type": "ip:port", "ioc": "10.0.0.1:443"},
            {"ioc_type": "domain", "ioc": "9.9.9.9"},
            {"ioc_type": "ip:port", "ioc": "2001:4860:4860::8888"},
        ],
    }

    def fake_open(request, timeout):
        assert request.full_url == "https://threatfox-api.abuse.ch/api/v1/"
        assert request.get_method() == "POST"
        assert request.get_header("Auth-key") == "test-key"
        assert json.loads(request.data) == {"query": "get_iocs", "days": 7}
        return _FakeResponse(json.dumps(response).encode(), request.full_url, 200)

    monkeypatch.setattr(generators, "_open_threatfox", fake_open, raising=False)
    result = build_iprep_map(tmp_path, feeds=(feed,), threatfox_auth_key="test-key", cache_dir=tmp_path / "cache")

    assert result.output.read_text(encoding="utf-8") == (
        '"1.1.1.1": "malware infra"\n"8.8.8.8": "malware infra"\n'
    )
    assert result.stats[0].status == "ok"
    assert "test-key" not in result.notice_output.read_text(encoding="utf-8")
    assert all(b"test-key" not in path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())


@pytest.mark.parametrize("response", [
    b'{"query_status":"invalid_auth_key"}',
    b'{"query_status":"ok","data":"invalid"}',
    b'not-json',
])
def test_threatfox_rejects_api_errors_and_malformed_payloads(tmp_path, monkeypatch, response) -> None:
    feed = next(feed for feed in IPREP_FEEDS if feed.name == "threatfox_ip_port_recent")
    monkeypatch.setattr(
        generators, "_open_threatfox",
        lambda request, timeout: _FakeResponse(response, request.full_url, 200),
        raising=False,
    )

    result = build_iprep_map(tmp_path, feeds=(feed,), threatfox_auth_key="test-key")

    assert result.stats[0].status == "error"
    assert result.count == 0
    assert "test-key" not in (result.stats[0].error or "")


def test_threatfox_truncated_response_records_feed_error(tmp_path, monkeypatch) -> None:
    feed = next(feed for feed in IPREP_FEEDS if feed.name == "threatfox_ip_port_recent")

    class TruncatedResponse(_FakeResponse):
        def read(self):
            raise http.client.IncompleteRead(b"partial", 100)

    monkeypatch.setattr(
        generators, "_open_threatfox",
        lambda request, timeout: TruncatedResponse(b"", request.full_url, 200),
    )

    result = build_iprep_map(tmp_path, feeds=(feed,), threatfox_auth_key="test-key")

    assert result.stats[0].status == "error"
    assert result.count == 0


def test_invalid_bitcoin_snapshot_reports_feed_error(tmp_path, monkeypatch) -> None:
    feed = Feed("bitcoin_test", "https://example.test/bitcoin", "bitcoin node", parser="bitcoin_nodes")
    now = datetime(2026, 12, 2, tzinfo=timezone.utc)
    monkeypatch.setattr(generators, "fetch_url", lambda url, **kwargs: (b"<html>8.8.8.8</html>", url, 200, now))

    result = build_iprep_map(tmp_path, feeds=(feed,), cache_enabled=False)

    assert result.count == 0
    assert result.stats[0].status == "error"


def test_invalid_bitcoin_snapshot_is_not_reused_from_cache(tmp_path, monkeypatch) -> None:
    feed = Feed("bitcoin_test", "https://example.test/bitcoin", "bitcoin node", parser="bitcoin_nodes")
    responses = [
        b"<html>temporary error</html>",
        b'{"nodes":{"8.8.8.8:8333":[70016]}}',
    ]
    monkeypatch.setattr(
        generators, "_open_url", lambda request, timeout: _FakeResponse(responses.pop(0), request.full_url, 200),
    )

    first = build_iprep_map(tmp_path / "out", feeds=(feed,), cache_dir=tmp_path / "cache")
    second = build_iprep_map(tmp_path / "out", feeds=(feed,), cache_dir=tmp_path / "cache")

    assert first.stats[0].status == "error"
    assert second.output.read_text(encoding="utf-8") == '"8.8.8.8": "bitcoin node"\n'


def test_truncated_bitcoin_gzip_does_not_abort_or_poison_cache(tmp_path, monkeypatch) -> None:
    feeds = (
        Feed("bitcoin_test", "https://example.test/bitcoin", "bitcoin node", parser="bitcoin_nodes"),
        Feed("other", "https://example.test/other", "attack source"),
    )
    bitcoin_responses = [b"\x1f\x8bbroken", b'{"nodes":{"8.8.8.8:8333":[]}}']

    def open_url(request, timeout):
        payload = bitcoin_responses.pop(0) if request.full_url.endswith("/bitcoin") else b"1.1.1.1\n"
        return _FakeResponse(payload, request.full_url, 200)

    monkeypatch.setattr(generators, "_open_url", open_url)
    first = build_iprep_map(tmp_path / "out", feeds=feeds, cache_dir=tmp_path / "cache")
    second = build_iprep_map(tmp_path / "out", feeds=feeds, cache_dir=tmp_path / "cache")

    assert [stat.status for stat in first.stats] == ["error", "ok"]
    assert [stat.status for stat in second.stats] == ["ok", "ok"]
    assert second.count == 2


def test_truncated_public_feed_response_does_not_abort_other_feeds(tmp_path, monkeypatch) -> None:
    feeds = (
        Feed("bitcoin_test", "https://example.test/bitcoin", "bitcoin node", parser="bitcoin_nodes"),
        Feed("other", "https://example.test/other", "attack source"),
    )

    class TruncatedResponse(_FakeResponse):
        def read(self):
            raise http.client.IncompleteRead(b"partial", 100)

    def open_url(request, timeout):
        if request.full_url.endswith("/bitcoin"):
            return TruncatedResponse(b"", request.full_url, 200)
        return _FakeResponse(b"1.1.1.1\n", request.full_url, 200)

    monkeypatch.setattr(generators, "_open_url", open_url)
    result = build_iprep_map(tmp_path, feeds=feeds, cache_enabled=False)

    assert [stat.status for stat in result.stats] == ["error", "ok"]
    assert result.count == 1


def test_selected_replacement_feeds_generate_expected_labels(tmp_path, monkeypatch) -> None:
    config = load_run_config(Path("config.toml"))
    payloads = {
        "monosans_proxies": b"http://1.1.1.1:8080\n",
        "iplocate_proxies": b"socks5://8.8.8.8:1080\n",
        "btc_nodes": b'{"nodes":{"9.9.9.9:8333":[70016]},"metadata":{"ip":"4.2.2.2"}}',
    }
    feeds = tuple(feed for feed in enabled_iprep_feeds(config) if feed.name in payloads)
    assert {feed.name for feed in feeds} == set(payloads)

    def fake_fetch(url, **kwargs):
        return payloads[kwargs["cache_identity"]], url, 200, datetime(2026, 12, 2, tzinfo=timezone.utc)

    monkeypatch.setattr(generators, "fetch_url", fake_fetch)
    result = build_iprep_map(tmp_path, feeds=feeds, cache_enabled=False)

    assert result.output.read_text(encoding="utf-8") == (
        '"1.1.1.1": "open proxy"\n'
        '"8.8.8.8": "open proxy"\n'
        '"9.9.9.9": "bitcoin node"\n'
    )
    assert all(stat.status == "ok" for stat in result.stats)


def test_build_iprep_map_aggregates_in_feed_order_and_records_errors(tmp_path, monkeypatch) -> None:
    now = datetime(2026, 6, 20, 12, 0, tzinfo=timezone.utc)
    feeds = (
        Feed("first", "https://example.test/first.txt", "bad reputation"),
        Feed("second", "https://example.test/second.txt", "malware infra"),
        Feed("failed", "https://example.test/failed.txt", "attack source"),
    )

    def fake_fetch_url(url, **kwargs):
        if kwargs["cache_identity"] == "failed":
            raise urllib.error.URLError("offline")
        payloads = {
            "first": b"8.8.8.8\n1.1.1.1\n",
            "second": b"8.8.8.8\n9.9.9.9\n",
        }
        return payloads[kwargs["cache_identity"]], url, 200, now

    monkeypatch.setattr(generators, "fetch_url", fake_fetch_url)

    result = build_iprep_map(tmp_path, feeds=feeds, workers=3, cache_enabled=False)

    assert result.count == 3
    assert result.output.read_text(encoding="utf-8") == (
        '"1.1.1.1": "bad reputation"\n'
        '"8.8.8.8": "bad reputation"\n'
        '"9.9.9.9": "malware infra"\n'
    )
    assert [(stat.name, stat.extracted, stat.added, stat.status) for stat in result.stats] == [
        ("first", 2, 2, "ok"),
        ("second", 2, 1, "ok"),
        ("failed", 0, 0, "error"),
    ]
    assert result.stats[-1].error is not None


def test_netapi_preserves_specific_feed_labels(tmp_path, monkeypatch) -> None:
    now = datetime(2026, 6, 20, 12, 0, tzinfo=timezone.utc)
    payloads = {
        "netapi_honeypot": b"1.1.1.1\n4.2.2.2\n8.8.8.8\n9.9.9.9\n",
        "firehol_php_dictionary_30d": b"1.1.1.1\n",
        "firehol_stopforumspam_30d": b"8.8.8.8\n",
        "turris": b"9.9.9.9\n",
    }
    feeds = tuple(feed for feed in IPREP_FEEDS if feed.name in payloads)

    def fake_fetch_url(url, **kwargs):
        return payloads[kwargs["cache_identity"]], url, 200, now

    monkeypatch.setattr(generators, "fetch_url", fake_fetch_url)
    result = build_iprep_map(tmp_path, feeds=feeds, cache_enabled=False)

    assert result.output.read_text(encoding="utf-8") == (
        '"1.1.1.1": "web scanner"\n'
        '"4.2.2.2": "attack source"\n'
        '"8.8.8.8": "forum spammer"\n'
        '"9.9.9.9": "service abuse"\n'
    )


def test_run_all_continues_when_cve_download_fails(tmp_path, monkeypatch) -> None:
    now = datetime(2026, 6, 20, 12, 0, tzinfo=timezone.utc)
    feeds = (Feed("ip_feed", "https://example.test/ip.txt", "bad reputation"),)

    def fake_fetch_url(url, **kwargs):
        if kwargs["cache_identity"] == "emerging_threats_sid_msg":
            raise urllib.error.URLError("cve down")
        return b"8.8.8.8\n", url, 200, now

    monkeypatch.setattr(generators, "fetch_url", fake_fetch_url)

    cve, iprep, message, ok = run_all(
        tmp_path,
        feeds=feeds,
        thresholds_enabled=True,
        min_cve=1,
        min_iprep=1,
        cache_enabled=False,
    )

    assert ok is False
    assert "CVE map: 0 < 1 FAIL" in message
    assert cve.count == 0
    assert cve.stats[0].status == "error"
    assert cve.stats[0].error is not None
    assert cve.output.exists()
    assert cve.output.read_text(encoding="utf-8") == ""
    assert iprep.count == 1
    assert iprep.stats[0].status == "ok"
    assert cve.notice_output == iprep.notice_output == tmp_path / "NOTICE"
    notice = (tmp_path / "NOTICE").read_text(encoding="utf-8")
    assert "| cve.yaml | emerging_threats_sid_msg |" in notice
    assert "| iprep.yaml | ip_feed |" in notice


def test_write_notice_file_documents_feed_attribution(tmp_path) -> None:
    result = BuildResult(
        output=tmp_path / "iprep.yaml",
        compressed_output=tmp_path / "iprep.yaml.bz2",
        count=3,
        stats=[
            FeedStat(
                name="dshield",
                tag="scan source",
                url="https://feeds.dshield.org/block.txt",
                final_url="https://feeds.dshield.org/block.txt",
                status="ok",
                retrieved_at=datetime(2026, 6, 20, 11, 58, tzinfo=timezone.utc),
                extracted=4,
                added=3,
            )
        ],
    )

    notice = write_notice_file(
        tmp_path,
        [result],
        generated_at=datetime(2026, 6, 20, 12, 0, tzinfo=timezone.utc),
    )
    text = notice.read_text(encoding="utf-8")

    assert "Generated at: 2026-06-20T12:00:00Z" in text
    assert "HTTP User-Agent" not in text
    assert "derived data from the listed upstream sources" in text
    assert "| iprep.yaml | dshield | DShield block list |" in text
    assert "2026-06-20T11:58:00Z" in text
    assert "Creative Commons BY-NC-SA 2.5" in text


def test_run_without_thresholds_or_logging_writes_no_logs(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(generators, "build_all_maps", _fake_build_all_maps)

    _cve, _iprep, message, ok = run_all(tmp_path)

    assert ok is True
    assert "GENERATED" in message
    assert not (tmp_path / "run.log").exists()
    assert not (tmp_path / "error.log").exists()


def test_logging_writes_run_log_and_error_log_for_failed_thresholds(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(generators, "build_all_maps", _fake_build_all_maps)

    _cve, _iprep, message, ok = run_all(tmp_path, logging_enabled=True)

    assert ok is False
    assert "ERROR" in message
    assert "Threshold check failed" in message
    assert "CVE map: 1 < 5,000 FAIL, missing 4,999" in message
    assert "IP reputation map: 1 < 200,000 FAIL, missing 199,999" in message
    assert (tmp_path / "run.log").exists()
    assert (tmp_path / "error.log").exists()
    assert "Threshold check failed" in (tmp_path / "run.log").read_text(encoding="utf-8")
    assert "Threshold check failed" in (tmp_path / "error.log").read_text(encoding="utf-8")


def test_logging_appends_new_runs_to_existing_logs(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(generators, "build_all_maps", _fake_build_all_maps)

    run_all(tmp_path, logging_enabled=True)
    run_all(tmp_path, logging_enabled=True)

    run_log = (tmp_path / "run.log").read_text(encoding="utf-8")
    error_log = (tmp_path / "error.log").read_text(encoding="utf-8")
    assert run_log.count("Threshold check failed:") == 2
    assert error_log.count("Threshold check failed:") == 2
    assert "\n\n" in run_log
    assert "\n\n" in error_log


def test_successful_logged_run_writes_only_run_log(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(generators, "build_all_maps", _fake_successful_build_all_maps)

    _cve, _iprep, message, ok = run_all(tmp_path, logging_enabled=True)

    assert ok is True
    assert "OK" in message
    assert (tmp_path / "run.log").exists()
    assert not (tmp_path / "error.log").exists()


def test_copy_compressed_output_copies_bz2_atomically(tmp_path) -> None:
    result = _write_bz2_result(tmp_path / "out", "iprep.yaml", 1, b"payload")
    target_dir = tmp_path / "pub" / "nested"

    copied = copy_compressed_output(result, target_dir)

    assert copied == target_dir / "iprep.yaml.bz2"
    assert copied.read_bytes() == result.compressed_output.read_bytes()
    assert result.bz2_copy == copied
    assert sorted(path.name for path in target_dir.iterdir()) == ["iprep.yaml.bz2"]


def test_copy_compressed_output_is_noop_for_same_directory(tmp_path) -> None:
    result = _write_bz2_result(tmp_path, "cve.yaml", 1, b"payload")

    copied = copy_compressed_output(result, tmp_path)

    assert copied == result.compressed_output
    assert result.bz2_copy == copied
    assert copied.read_bytes() == b"payload"
    assert not (tmp_path / "cve.yaml.bz2.tmp").exists()


def test_build_iprep_map_copies_bz2_to_bz2_dir(tmp_path, monkeypatch) -> None:
    now = datetime(2026, 6, 20, 12, 0, tzinfo=timezone.utc)
    feeds = (Feed("first", "https://example.test/first.txt", "bad reputation"),)
    monkeypatch.setattr(generators, "fetch_url", lambda url, **_kwargs: (b"8.8.8.8\n", url, 200, now))

    result = build_iprep_map(tmp_path / "out", feeds=feeds, cache_enabled=False, bz2_dir=tmp_path / "pub")

    assert result.bz2_copy == tmp_path / "pub" / "iprep.yaml.bz2"
    assert result.bz2_copy.read_bytes() == result.compressed_output.read_bytes()
    assert sorted(path.name for path in (tmp_path / "pub").iterdir()) == ["iprep.yaml.bz2"]


def test_run_all_copies_bz2_files_when_run_succeeds(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(generators, "build_all_maps", _fake_writing_build_all_maps(5_000, 200_000))
    bz2_dir = tmp_path / "pub"

    cve, iprep, message, ok = run_all(tmp_path / "out", thresholds_enabled=True, bz2_dir=bz2_dir)

    assert ok is True
    assert cve.bz2_copy == bz2_dir / "cve.yaml.bz2"
    assert iprep.bz2_copy == bz2_dir / "iprep.yaml.bz2"
    assert (bz2_dir / "cve.yaml.bz2").read_bytes() == b"cve"
    assert (bz2_dir / "iprep.yaml.bz2").read_bytes() == b"iprep"
    assert "bz2_dir not updated" not in message


def test_run_all_keeps_bz2_dir_unchanged_when_thresholds_fail(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(generators, "build_all_maps", _fake_writing_build_all_maps(1, 1))
    bz2_dir = tmp_path / "pub"
    bz2_dir.mkdir()
    (bz2_dir / "iprep.yaml.bz2").write_bytes(b"last good")

    cve, iprep, message, ok = run_all(tmp_path / "out", logging_enabled=True, bz2_dir=bz2_dir)

    assert ok is False
    assert cve.bz2_copy is None
    assert iprep.bz2_copy is None
    assert (bz2_dir / "iprep.yaml.bz2").read_bytes() == b"last good"
    assert not (bz2_dir / "cve.yaml.bz2").exists()
    assert "bz2_dir not updated: threshold check failed." in message
    assert "bz2_dir not updated" in (tmp_path / "out" / "error.log").read_text(encoding="utf-8")


def test_thresholds_pass_when_counts_reach_minimum() -> None:
    results = evaluate_thresholds(5_000, 200_000, min_cve=5_000, min_iprep=200_000)

    assert all(result.ok for result in results)


def _fake_build_all_maps(output_dir: Path, **_kwargs) -> tuple[BuildResult, BuildResult]:
    cve = BuildResult(
        output=output_dir / "cve.yaml",
        compressed_output=output_dir / "cve.yaml.bz2",
        count=1,
    )
    iprep = BuildResult(
        output=output_dir / "iprep.yaml",
        compressed_output=output_dir / "iprep.yaml.bz2",
        count=1,
    )
    return cve, iprep


def _fake_successful_build_all_maps(output_dir: Path, **_kwargs) -> tuple[BuildResult, BuildResult]:
    cve = BuildResult(
        output=output_dir / "cve.yaml",
        compressed_output=output_dir / "cve.yaml.bz2",
        count=5_000,
    )
    iprep = BuildResult(
        output=output_dir / "iprep.yaml",
        compressed_output=output_dir / "iprep.yaml.bz2",
        count=200_000,
    )
    return cve, iprep


def _write_bz2_result(output_dir: Path, name: str, count: int, payload: bytes) -> BuildResult:
    output_dir.mkdir(parents=True, exist_ok=True)
    compressed = output_dir / f"{name}.bz2"
    compressed.write_bytes(payload)
    return BuildResult(output=output_dir / name, compressed_output=compressed, count=count)


def _fake_writing_build_all_maps(cve_count: int, iprep_count: int):
    def fake(output_dir: Path, **_kwargs) -> tuple[BuildResult, BuildResult]:
        return (
            _write_bz2_result(output_dir, "cve.yaml", cve_count, b"cve"),
            _write_bz2_result(output_dir, "iprep.yaml", iprep_count, b"iprep"),
        )

    return fake


class _FakeResponse:
    def __init__(self, payload: bytes, url: str, status: int) -> None:
        self._payload = payload
        self._url = url
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, _exc_type, _exc, _traceback) -> None:
        return None

    def read(self) -> bytes:
        return self._payload

    def geturl(self) -> str:
        return self._url


def _age_cache_entry(cache_dir: Path, retrieved_at: str) -> None:
    metadata_path = next(cache_dir.glob("*.json"))
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["retrieved_at"] = retrieved_at
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
