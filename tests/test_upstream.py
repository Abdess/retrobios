"""Tests for the upstream repository access module (no network)."""

from __future__ import annotations

import tests

import contextlib
import http.client
import io
import os
import tempfile
import socket
import unittest
from unittest import mock
import urllib.error
import urllib.request
from pathlib import Path

from core import upstream
from core import forgehttp
from core import upstreamtree
from core.upstream import make_repo, parse_repo, raw_url


def _no_network(url: str):
    """Any call reaching here is a leak: the suite must stay offline."""
    raise AssertionError(f"test reached the network: {url}")


class _Body:
    def __init__(self, payload: bytes):
        self._stream = io.BytesIO(payload)

    def read(self, size: int = -1) -> bytes:
        return self._stream.read(size)


def _http_error(code: int, headers=None) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://host/x", code, "msg", headers, None)


class TestParseRepo(unittest.TestCase):
    def test_github(self):
        repo = parse_repo("https://github.com/libretro/beetle-psx-libretro")
        self.assertEqual(repo.family, "github")
        self.assertEqual(repo.owner, "libretro")
        self.assertEqual(repo.name, "beetle-psx-libretro")

    def test_github_trailing_git_and_slash(self):
        self.assertEqual(
            parse_repo("https://github.com/mamedev/mame.git/"),
            parse_repo("https://github.com/mamedev/mame"),
        )

    def test_gitlab(self):
        repo = parse_repo("https://gitlab.com/recalbox/recalbox")
        self.assertEqual(repo.family, "gitlab")

    def test_gitlab_subgroup_keeps_the_whole_namespace(self):
        repo = parse_repo(
            "https://gitlab.com/recalbox/packages/standalone/rb5000/-/tree/main"
        )
        self.assertEqual(repo.owner, "recalbox/packages/standalone")
        self.assertEqual(repo.name, "rb5000")
        self.assertEqual(
            raw_url(repo, "abc123", "source/Engine.cpp"),
            "https://gitlab.com/recalbox/packages/standalone/rb5000"
            "/-/raw/abc123/source/Engine.cpp",
        )

    def test_voidpoint_is_a_gitlab(self):
        """eduke32 and fury were skipped as an unsupported host."""
        repo = parse_repo("https://voidpoint.io/terminx/eduke32")
        self.assertEqual(repo.family, "gitlab")
        self.assertEqual(repo.api_base, "https://voidpoint.io/api/v4")
        self.assertEqual(
            raw_url(repo, "abc123", "source/build/src/build.cpp"),
            "https://voidpoint.io/terminx/eduke32/-/raw/abc123/source/build/src/build.cpp",
        )

    def test_libretro_gitlab_is_a_gitlab(self):
        repo = parse_repo("https://git.libretro.com/libretro/wqxemu.git")
        self.assertEqual(repo.family, "gitlab")
        self.assertEqual(repo.api_base, "https://git.libretro.com/api/v4")
        self.assertEqual(repo.slug, "libretro/wqxemu")

    def test_codeberg_is_forgejo(self):
        self.assertEqual(parse_repo("https://codeberg.org/a/b").family, "forgejo")

    def test_known_forgejo_instances(self):
        for url in (
            "https://git.citron-emu.org/citron/emu",
            "https://git.eden-emu.dev/eden-emu/eden",
            "https://git.ryujinx.app/projects/Kenji-NX",
        ):
            self.assertEqual(parse_repo(url).family, "forgejo")

    def test_unsupported_host(self):
        self.assertIsNone(parse_repo("https://sourceforge.net/projects/vice"))

    def test_non_repository_url(self):
        self.assertIsNone(parse_repo("https://mednafen.github.io/"))

    def test_empty(self):
        self.assertIsNone(parse_repo(""))


class TestRawUrl(unittest.TestCase):
    def test_github_raw(self):
        repo = parse_repo("https://github.com/libretro/x")
        self.assertEqual(
            raw_url(repo, "abc123", "src/main.cpp"),
            "https://raw.githubusercontent.com/libretro/x/abc123/src/main.cpp",
        )

    def test_gitlab_raw(self):
        repo = parse_repo("https://gitlab.com/g/p")
        self.assertEqual(
            raw_url(repo, "abc123", "a.c"),
            "https://gitlab.com/g/p/-/raw/abc123/a.c",
        )

    def test_forgejo_raw(self):
        repo = parse_repo("https://codeberg.org/g/p")
        self.assertEqual(
            raw_url(repo, "abc123", "a.c"),
            "https://codeberg.org/g/p/raw/commit/abc123/a.c",
        )

    def test_forgejo_fetches_through_the_api(self):
        # git.ngram.ca serves an HTML proof-of-work page on /raw/commit,
        # which fetch_file would have cached as the file's lines.
        from core import upstream

        repo = parse_repo("https://git.ngram.ca/mirrors/Ryujinx")
        self.assertEqual(
            upstream.content_url(repo, "abc123", "src/a b.cs"),
            "https://git.ngram.ca/api/v1/repos/mirrors/Ryujinx/raw/src/a%20b.cs?ref=abc123",
        )
        github = parse_repo("https://github.com/o/n")
        self.assertEqual(
            upstream.content_url(github, "s", "a.c"), raw_url(github, "s", "a.c")
        )

    def test_path_is_quoted(self):
        repo = parse_repo("https://github.com/o/n")
        self.assertIn("src/a%20b.cpp", raw_url(repo, "s", "src/a b.cpp"))


class TestMakeRepo(unittest.TestCase):
    def test_rebuilds_a_known_host(self):
        self.assertEqual(
            make_repo("github.com", "o", "n"), parse_repo("https://github.com/o/n")
        )

    def test_unknown_host_returns_none(self):
        self.assertIsNone(make_repo("example.invalid", "o", "n"))


class TestTokenScope(unittest.TestCase):
    """GITHUB_TOKEN must never reach a forge other than GitHub."""

    def setUp(self):
        self._orig = os.environ.get("GITHUB_TOKEN")
        os.environ["GITHUB_TOKEN"] = "gho_secret"

    def tearDown(self):
        if self._orig is None:
            os.environ.pop("GITHUB_TOKEN", None)
        else:
            os.environ["GITHUB_TOKEN"] = self._orig

    def test_sent_to_github_api(self):
        h = forgehttp.forge_headers("https://api.github.com/repos/o/n/commits")
        self.assertEqual(h["Authorization"], "Bearer gho_secret")

    def test_sent_to_github_raw(self):
        h = forgehttp.forge_headers("https://raw.githubusercontent.com/o/n/sha/a.c")
        self.assertIn("Authorization", h)

    def test_withheld_from_codeberg(self):
        h = forgehttp.forge_headers("https://codeberg.org/api/v1/repos/o/n/commits")
        self.assertNotIn("Authorization", h)

    def test_withheld_from_gitlab(self):
        h = forgehttp.forge_headers("https://gitlab.com/api/v4/projects/x/repository/commits")
        self.assertNotIn("Authorization", h)

    def test_withheld_from_forgejo_instances(self):
        for host in ("git.citron-emu.org", "git.eden-emu.dev", "git.ryujinx.app"):
            h = forgehttp.forge_headers(f"https://{host}/api/v1/repos/o/n/commits")
            self.assertNotIn("Authorization", h, host)

    def test_withheld_from_a_lookalike_host(self):
        h = forgehttp.forge_headers("https://github.com.evil.example/repos/o/n")
        self.assertNotIn("Authorization", h)

    def test_withheld_from_a_url_that_only_names_the_api(self):
        h = forgehttp.forge_headers("https://evil.example/x?next=https://api.github.com/")
        self.assertNotIn("Authorization", h)

    def test_withheld_from_the_web_host(self):
        # A release download on github.com redirects to asset storage, and
        # urllib carries the header across the redirect.
        h = forgehttp.forge_headers("https://github.com/o/n/releases/download/v1/a.zip")
        self.assertNotIn("Authorization", h)

    def test_absent_token_adds_no_header(self):
        os.environ.pop("GITHUB_TOKEN", None)
        h = forgehttp.forge_headers("https://api.github.com/repos/o/n")
        self.assertNotIn("Authorization", h)


class TestHttpFailure(unittest.TestCase):
    """Only an actual quota signal may abort a whole run."""

    def test_429_is_a_rate_limit(self):
        self.assertIsInstance(
            forgehttp._http_failure("u", _http_error(429)), forgehttp.RateLimitError
        )

    def test_429_names_the_wait_the_forge_asks_for(self):
        failure = forgehttp._http_failure("u", _http_error(429, {"Retry-After": "1833"}))
        self.assertIn("retry after 1833 s", str(failure))

    def test_403_with_exhausted_quota_is_a_rate_limit(self):
        exc = _http_error(403, {"X-RateLimit-Remaining": "0"})
        self.assertIsInstance(
            forgehttp._http_failure("u", exc), forgehttp.RateLimitError
        )

    def test_403_with_quota_left_is_not(self):
        exc = _http_error(403, {"X-RateLimit-Remaining": "4970"})
        failure = forgehttp._http_failure("u", exc)
        self.assertIsInstance(failure, forgehttp.UpstreamError)
        self.assertNotIsInstance(failure, forgehttp.RateLimitError)

    def test_bare_403_from_a_forge_is_not_a_rate_limit(self):
        failure = forgehttp._http_failure("u", _http_error(403))
        self.assertIsInstance(failure, forgehttp.UpstreamError)
        self.assertNotIsInstance(failure, forgehttp.RateLimitError)

    def test_525_is_a_plain_upstream_error(self):
        failure = forgehttp._http_failure("u", _http_error(525))
        self.assertIsInstance(failure, forgehttp.UpstreamError)
        self.assertNotIsInstance(failure, forgehttp.RateLimitError)


@tests.ONLINE
class TestFetchRetry(unittest.TestCase):
    """Transient network failures are retried, definitive answers are not."""

    def setUp(self):
        self._orig = (urllib.request.urlopen, forgehttp._sleep)
        self.slept: list[float] = []
        forgehttp._sleep = self.slept.append
        forgehttp._exhausted_hosts.clear()

    def tearDown(self):
        urllib.request.urlopen, forgehttp._sleep = self._orig
        forgehttp._exhausted_hosts.clear()

    def _serve(self, outcomes):
        self.calls = 0

        def opener(req, timeout=None):
            outcome = outcomes[min(self.calls, len(outcomes) - 1)]
            self.calls += 1
            if isinstance(outcome, Exception):
                raise outcome
            return contextlib.nullcontext(_Body(outcome))

        urllib.request.urlopen = opener

    def test_dropped_connection_is_retried_then_succeeds(self):
        dropped = http.client.RemoteDisconnected("closed")
        self._serve([dropped, b"payload"])
        self.assertEqual(forgehttp.fetch_body("https://host/x"), b"payload")
        self.assertEqual(self.calls, 2)
        self.assertEqual(len(self.slept), 1)

    def test_retries_are_bounded(self):
        self._serve([http.client.RemoteDisconnected("closed")])
        with self.assertRaises(forgehttp.UpstreamError):
            forgehttp.fetch_body("https://host/x")
        self.assertEqual(self.calls, forgehttp.RETRIES)

    def test_server_error_is_retried(self):
        self._serve([_http_error(503)])
        with self.assertRaises(forgehttp.UpstreamError):
            forgehttp.fetch_body("https://host/x")
        self.assertEqual(self.calls, forgehttp.RETRIES)

    def test_forbidden_is_not_retried(self):
        self._serve([_http_error(403)])
        with self.assertRaises(forgehttp.UpstreamError):
            forgehttp.fetch_body("https://host/x")
        self.assertEqual(self.calls, 1)

    def test_missing_file_is_not_retried(self):
        self._serve([_http_error(404)])
        self.assertIsNone(forgehttp.fetch_body("https://host/x"))
        self.assertEqual(self.calls, 1)

    @staticmethod
    def _limited(retry_after: str | None = None) -> urllib.error.HTTPError:
        import email.message

        headers = email.message.Message()
        if retry_after is not None:
            headers["Retry-After"] = retry_after
        return _http_error(429, headers)

    def test_rate_limit_is_waited_out(self):
        # git.libretro.com answered 429 on cemu's tree a few hundred
        # requests into a pass, and the whole pass stopped.
        self._serve([self._limited("7"), self._limited(), b"payload"])
        self.assertEqual(forgehttp.fetch_body("https://host/x"), b"payload")
        self.assertEqual(self.slept, [7.0, forgehttp.RATE_LIMIT_WAITS[1]])

    def test_lasting_rate_limit_mutes_the_host_only(self):
        self._serve([self._limited()])
        with self.assertRaises(forgehttp.RateLimitError) as caught:
            forgehttp.fetch_body("https://host/x")
        self.assertEqual(caught.exception.host, "host")
        self.assertEqual(self.calls, len(forgehttp.RATE_LIMIT_WAITS) + 1)
        # The same host is not asked again, another one still is.
        with self.assertRaises(forgehttp.RateLimitError):
            forgehttp.fetch_body("https://host/y")
        self.assertEqual(self.calls, len(forgehttp.RATE_LIMIT_WAITS) + 1)
        self._serve([b"other"])
        self.assertEqual(forgehttp.fetch_body("https://other/x"), b"other")

    def test_long_retry_after_is_not_waited(self):
        self._serve([self._limited(str(int(forgehttp.RATE_LIMIT_WAIT_CAP) + 1))])
        with self.assertRaises(forgehttp.RateLimitError):
            forgehttp.fetch_body("https://host/x")
        self.assertEqual((self.calls, self.slept), (1, []))

    def test_goatcounter_reset_header_is_waited_with_a_second_more(self):
        import email.message

        headers = email.message.Message()
        headers["X-Rate-Limit-Reset"] = "3"
        self._serve([_http_error(429, headers), b"payload"])
        self.assertEqual(forgehttp.fetch_body("https://host/x"), b"payload")
        self.assertEqual(self.slept, [4.0])

    def test_download_retries_a_cut_stream_and_writes_whole(self):
        class Cut:
            def read(self, size: int = -1) -> bytes:
                raise http.client.IncompleteRead(b"par")

        outcomes: list = [Cut(), _Body(b"payload")]

        def opener(req, timeout=None):
            body = outcomes.pop(0)
            body.headers = {"Content-Disposition": "attachment"}
            return contextlib.nullcontext(body)

        urllib.request.urlopen = opener
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "file.bin"
            served = forgehttp.download("https://host/file.bin", target)
            self.assertEqual(target.read_bytes(), b"payload")
            self.assertEqual(served["Content-Disposition"], "attachment")
            self.assertEqual(os.listdir(tmp), ["file.bin"])
        self.assertEqual(len(self.slept), 1)

    def test_download_refused_by_its_check_writes_nothing(self):
        def opener(req, timeout=None):
            body = _Body(b"payload")
            body.headers = {}
            return contextlib.nullcontext(body)

        urllib.request.urlopen = opener
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "file.bin"
            target.write_bytes(b"old")
            self.assertIsNone(forgehttp.download("https://host/f", target, accept=lambda _p: False))
            self.assertEqual(target.read_bytes(), b"old")
            self.assertEqual(os.listdir(tmp), ["file.bin"])

    def test_download_past_the_cap_raises_and_leaves_nothing(self):
        def opener(req, timeout=None):
            body = _Body(b"x" * 10)
            body.headers = {}
            return contextlib.nullcontext(body)

        urllib.request.urlopen = opener
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                forgehttp.download("https://host/f", Path(tmp) / "f", max_bytes=4)
            self.assertEqual(os.listdir(tmp), [])

    def test_a_body_past_the_cap_has_its_own_error(self):
        self._serve([b"x" * 11])
        with self.assertRaises(forgehttp.ResponseTooLargeError) as caught:
            forgehttp.fetch_body("https://host/x", max_bytes=10)
        # Callers written against ValueError still catch it.
        self.assertIsInstance(caught.exception, ValueError)
        self.assertEqual(self.calls, 1)

    def test_a_body_at_the_cap_is_read(self):
        self._serve([b"x" * 10])
        self.assertEqual(forgehttp.fetch_body("https://host/x", max_bytes=10), b"x" * 10)

    def test_exhausted_github_quota_is_not_waited(self):
        import email.message

        headers = email.message.Message()
        headers["X-RateLimit-Remaining"] = "0"
        self._serve([_http_error(403, headers)])
        with self.assertRaises(forgehttp.RateLimitError):
            forgehttp.fetch_body("https://host/x")
        self.assertEqual((self.calls, self.slept), (1, []))


@tests.ONLINE
class TestGoneUpstream(unittest.TestCase):
    """A forge that will not come back is a fact, not a failure to retry.

    yuzu and suyu answer 451, citron's host no longer resolves. Retrying
    those three times with backoff costs a minute per pass and still ends
    in the same place, and calling them errors buries the profiles that
    have something to say.
    """

    def setUp(self):
        self._orig = (urllib.request.urlopen, forgehttp._sleep)
        self.slept: list[float] = []
        forgehttp._sleep = self.slept.append
        self.calls = 0

    def tearDown(self):
        urllib.request.urlopen, forgehttp._sleep = self._orig

    def _serve(self, outcome):
        def opener(req, timeout=None):
            self.calls += 1
            raise outcome

        urllib.request.urlopen = opener

    def test_legal_takedown_is_gone_and_not_retried(self):
        self._serve(_http_error(451))
        with self.assertRaises(forgehttp.GoneError):
            forgehttp.fetch_body("https://host/x")
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.slept, [])

    def test_http_gone_is_gone(self):
        self._serve(_http_error(410))
        with self.assertRaises(forgehttp.GoneError):
            forgehttp.fetch_body("https://host/x")
        self.assertEqual(self.calls, 1)

    def test_unresolvable_host_is_gone_and_not_retried(self):
        self._serve(urllib.error.URLError(
            socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        ))
        with mock.patch.object(forgehttp, "_resolver_answers", return_value=True), \
                self.assertRaises(forgehttp.GoneError):
            forgehttp.fetch_body("https://host/x")
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.slept, [])

    def test_a_local_resolver_outage_is_not_gone(self):
        """With DNS down here, every forge looked gone and profile_sync
        listed nothing to review, exiting 0."""
        for errno, resolver in ((socket.EAI_NONAME, False), (socket.EAI_AGAIN, True)):
            with self.subTest(errno=errno, resolver=resolver):
                self._serve(urllib.error.URLError(socket.gaierror(errno, "no")))
                with mock.patch.object(forgehttp, "_resolver_answers", return_value=resolver), \
                        self.assertRaises(forgehttp.UpstreamError) as caught:
                    forgehttp.fetch_body("https://host/x")
                self.assertNotIsInstance(caught.exception, forgehttp.GoneError)

    def test_a_gone_error_is_still_an_upstream_error(self):
        self._serve(_http_error(451))
        with self.assertRaises(forgehttp.UpstreamError):
            forgehttp.fetch_body("https://host/x")

    def test_refused_request_is_not_gone(self):
        """403 is a forge refusing a request, which anti-bot filters do."""
        self._serve(_http_error(403))
        with self.assertRaises(forgehttp.UpstreamError) as caught:
            forgehttp.fetch_body("https://host/x")
        self.assertNotIsInstance(caught.exception, forgehttp.GoneError)

    def test_a_dropped_connection_is_not_gone(self):
        self._serve(http.client.RemoteDisconnected("closed"))
        with self.assertRaises(forgehttp.UpstreamError) as caught:
            forgehttp.fetch_body("https://host/x")
        self.assertNotIsInstance(caught.exception, forgehttp.GoneError)
        self.assertEqual(self.calls, forgehttp.RETRIES)



class TheOfflineSwitchHoldsAtTheGateway(unittest.TestCase):
    """RETROBIOS_OFFLINE is read by core.upstream itself: a caller that did
    not pass offline=True made the request anyway, untokened."""

    def setUp(self):
        patcher = mock.patch.dict(os.environ, {"RETROBIOS_OFFLINE": "1"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_the_rule_is_the_flag_or_the_variable(self):
        self.assertTrue(upstream.run_is_offline(False))
        self.assertTrue(upstream.run_is_offline(None))
        with mock.patch.dict(os.environ, {"RETROBIOS_OFFLINE": ""}):
            self.assertFalse(upstream.run_is_offline())
            self.assertTrue(upstream.run_is_offline(True))

    def test_no_request_goes_out(self):
        with mock.patch.object(urllib.request, "urlopen", side_effect=_no_network) as urlopen:
            with self.assertRaises(forgehttp.OfflineError):
                forgehttp.fetch_body("https://api.github.com/rate_limit", accept_json=True)
            with self.assertRaises(forgehttp.NotCachedError):
                forgehttp.download("https://host/x", tests.scratch_dir(self) / "x")
        urlopen.assert_not_called()

    def test_a_file_address_is_read_offline(self):
        """A file: address is this machine's: refusing it made every test that
        serves a fixture through file:// fail once the guard moved into
        open_retrying."""
        held = tests.scratch_dir(self) / "held.txt"
        held.write_bytes(b"local")
        self.assertEqual(forgehttp.fetch_body(held.as_uri()), b"local")

    def test_the_cache_answers_as_an_offline_run(self):
        cache = str(tests.scratch_dir(self))
        with mock.patch.object(forgehttp, "http_json", side_effect=_no_network), \
                mock.patch.object(forgehttp, "http_text", side_effect=_no_network):
            self.assertIsNone(upstream.cached_api("https://api.github.com/x", cache, False))
            with self.assertRaises(forgehttp.NotCachedError):
                upstream.fetch_file(parse_repo("https://github.com/o/n"), "abc", "a.c", cache)


@tests.ONLINE
class TestCache(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.repo = parse_repo("https://github.com/o/n")
        self.calls: list[str] = []
        self._orig = (forgehttp.http_text, forgehttp.http_json)
        forgehttp.http_text = self._fake
        forgehttp.http_json = _no_network

    def tearDown(self):
        forgehttp.http_text, forgehttp.http_json = self._orig
        self.tmp.cleanup()

    def _fake(self, url: str) -> str | None:
        self.calls.append(url)
        return "line one\nline two\n"

    def test_path_includes_host_slug_and_sha(self):
        p = upstream.cache_path(self.dir, self.repo, "abc123", "src/a.cpp")
        self.assertIn("github.com", str(p))
        self.assertIn("o", str(p))
        self.assertIn("abc123", str(p))

    def test_path_is_contained_in_cache_dir(self):
        p = upstream.cache_path(self.dir, self.repo, "abc", "../../escape.c")
        self.assertTrue(str(p.resolve()).startswith(str(Path(self.dir).resolve())))

    def test_fetch_then_cache_hit(self):
        first = upstream.fetch_file(self.repo, "abc", "a.c", self.dir)
        second = upstream.fetch_file(self.repo, "abc", "a.c", self.dir)
        self.assertEqual(first, ["line one", "line two"])
        self.assertEqual(second, first)
        self.assertEqual(len(self.calls), 1)

    def test_offline_miss_is_not_absence(self):
        # Returning None made profile_sync report an existing file as GONE.
        with self.assertRaises(forgehttp.NotCachedError):
            upstream.fetch_file(self.repo, "abc", "a.c", self.dir, offline=True)
        self.assertEqual(self.calls, [])

    def test_offline_cached_absence_stays_absence(self):
        upstream.write_cache(
            upstream.cache_path(self.dir, self.repo, "abc", "gone.c"), upstream.ABSENT
        )
        self.assertIsNone(
            upstream.fetch_file(self.repo, "abc", "gone.c", self.dir, offline=True)
        )
        self.assertEqual(self.calls, [])

    def test_offline_hit_serves_cache(self):
        upstream.fetch_file(self.repo, "abc", "a.c", self.dir)
        self.calls.clear()
        self.assertEqual(
            upstream.fetch_file(self.repo, "abc", "a.c", self.dir, offline=True),
            ["line one", "line two"],
        )
        self.assertEqual(self.calls, [])

    def test_missing_file_is_cached_as_absent(self):
        forgehttp.http_text = lambda url: None
        self.assertIsNone(upstream.fetch_file(self.repo, "abc", "gone.c", self.dir))
        self.assertIsNone(
            upstream.fetch_file(self.repo, "abc", "gone.c", self.dir, offline=True)
        )

    def test_write_leaves_no_temporary_behind(self):
        target = Path(self.dir) / "sub" / "f.txt"
        upstream.write_cache(target, "payload")
        self.assertEqual(target.read_text(encoding="utf-8"), "payload")
        siblings = list(target.parent.iterdir())
        self.assertEqual([p.name for p in siblings], ["f.txt"])


class TestCacheCollision(unittest.TestCase):
    def test_a_file_where_a_directory_is_needed_skips_the_write(self):
        # A profile citing both a directory and files inside it caches the
        # directory as a file first, and that must not break the files.
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            (base / "C64DTV").write_text("", encoding="utf-8")
            upstream.write_cache(base / "C64DTV" / "basic.bin", "data")
            self.assertTrue((base / "C64DTV").is_file())


@tests.ONLINE
class TestRevisions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.repo = parse_repo("https://github.com/o/n")
        self.responses: dict[str, object] = {}
        self.calls: list[str] = []
        self._orig = (forgehttp.http_json, forgehttp.http_text)
        forgehttp.http_json = self._fake
        forgehttp.http_text = _no_network

    def tearDown(self):
        forgehttp.http_json, forgehttp.http_text = self._orig
        self.tmp.cleanup()

    def _fake(self, url: str):
        self.calls.append(url)
        for fragment, payload in self.responses.items():
            if fragment in url:
                return payload
        return None

    def test_resolve_head_github(self):
        self.responses["/commits"] = [{"sha": "deadbeef"}]
        self.assertEqual(upstream.resolve_head(self.repo, self.dir), "deadbeef")

    def test_resolve_head_without_a_cache_keeps_nothing(self):
        """A scraper's branch head is asked each time and never cached."""
        self.responses["/commits"] = [{"sha": "f00d"}]
        self.assertEqual(upstream.resolve_head(self.repo, None, branch="main"), "f00d")
        self.assertEqual(upstream.resolve_head(self.repo, None, branch="main"), "f00d")
        self.assertEqual(len(self.calls), 2)
        self.assertIn("sha=main", self.calls[0])
        self.assertEqual(os.listdir(self.dir), [])
        with self.assertRaises(forgehttp.NotCachedError):
            upstream.resolve_head(self.repo, None, offline=True)

    def test_resolve_head_gitlab_uses_id(self):
        repo = parse_repo("https://gitlab.com/g/p")
        self.responses["/repository/commits"] = [{"id": "cafe"}]
        self.assertEqual(upstream.resolve_head(repo, self.dir), "cafe")

    def test_resolve_commit_at_passes_date(self):
        self.responses["/commits"] = [{"sha": "abc"}]
        self.assertEqual(
            upstream.resolve_commit_at(self.repo, "2026-03-29", self.dir), "abc"
        )
        self.assertIn("2026-03-29", self.calls[0])

    def test_an_uncached_tip_offline_is_unknown_not_absent(self):
        """xenios-jp/XeniOS was dropped offline, its preview tip never
        cached, and its citations were judged against the other repository."""
        with self.assertRaises(forgehttp.NotCachedError):
            upstream.resolve_head(self.repo, self.dir, offline=True, branch="preview")
        with self.assertRaises(forgehttp.NotCachedError):
            upstream.resolve_commit_at(self.repo, "2026-03-29", self.dir, offline=True)
        self.assertEqual(self.calls, [])

    def test_a_cached_absence_offline_is_still_absent(self):
        self.assertIsNone(upstream.resolve_head(self.repo, self.dir, branch="gone"))
        self.assertIsNone(
            upstream.resolve_head(self.repo, self.dir, offline=True, branch="gone")
        )

    def test_api_response_is_cached(self):
        self.responses["/commits"] = [{"sha": "abc"}]
        upstream.resolve_commit_at(self.repo, "2026-03-29", self.dir)
        upstream.resolve_commit_at(self.repo, "2026-03-29", self.dir)
        self.assertEqual(len(self.calls), 1)

    def test_a_branch_tip_is_refreshed_once_stale(self):
        import os as _os
        import hashlib as _hashlib
        self.responses["/commits"] = [{"sha": "old"}]
        self.assertEqual(upstream.resolve_head(self.repo, self.dir), "old")
        url = upstream._commits_url(self.repo, None, None)
        cached = (
            Path(self.dir) / "_api"
            / f"{_hashlib.sha256(url.encode()).hexdigest()}.json"
        )
        stale = _os.path.getmtime(cached) - upstream.MOVING_TTL - 1
        _os.utime(cached, (stale, stale))
        self.responses["/commits"] = [{"sha": "new"}]
        self.assertEqual(upstream.resolve_head(self.repo, self.dir), "new")
        self.assertEqual(len(self.calls), 2)

    def test_a_stale_tip_still_serves_offline(self):
        import os as _os
        import hashlib as _hashlib
        self.responses["/commits"] = [{"sha": "old"}]
        upstream.resolve_head(self.repo, self.dir)
        url = upstream._commits_url(self.repo, None, None)
        cached = (
            Path(self.dir) / "_api"
            / f"{_hashlib.sha256(url.encode()).hexdigest()}.json"
        )
        stale = _os.path.getmtime(cached) - upstream.MOVING_TTL - 1
        _os.utime(cached, (stale, stale))
        self.assertEqual(upstream.resolve_head(self.repo, self.dir, offline=True), "old")
        self.assertEqual(len(self.calls), 1)

    def test_a_dated_lookup_is_cached_for_good(self):
        import os as _os
        import hashlib as _hashlib
        self.responses["/commits"] = [{"sha": "abc"}]
        upstream.resolve_commit_at(self.repo, "2026-03-29", self.dir)
        url = upstream._commits_url(self.repo, "2026-03-29", None)
        cached = (
            Path(self.dir) / "_api"
            / f"{_hashlib.sha256(url.encode()).hexdigest()}.json"
        )
        _os.utime(cached, (0, 0))
        upstream.resolve_commit_at(self.repo, "2026-03-29", self.dir)
        self.assertEqual(len(self.calls), 1)

    def test_empty_history_returns_none(self):
        self.responses["/commits"] = []
        self.assertIsNone(upstream.resolve_head(self.repo, self.dir))

    def test_list_tags(self):
        self.responses["/tags"] = [{"name": "v1.2"}, {"name": "v1.1"}]
        self.assertEqual(upstream.list_tags(self.repo, self.dir), ["v1.2", "v1.1"])

    def test_resolve_tag_commit(self):
        self.responses["/tags"] = [{"name": "v1.2", "commit": {"sha": "tagsha"}}]
        self.assertEqual(
            upstream.resolve_tag_commit(self.repo, "v1.2", self.dir), "tagsha"
        )

    def test_latest_release(self):
        self.responses["/releases/latest"] = {
            "tag_name": "v3.0.0",
            "published_at": "2026-06-14T10:00:00Z",
            "prerelease": False,
        }
        rel = upstream.latest_release(self.repo, self.dir)
        self.assertEqual(rel.tag, "v3.0.0")
        self.assertEqual(rel.date, "2026-06-14")
        self.assertFalse(rel.is_prerelease)

    def test_missing_release_returns_none(self):
        self.assertIsNone(upstream.latest_release(self.repo, self.dir))

    def test_rate_limit_propagates(self):
        def boom(url: str):
            raise forgehttp.RateLimitError("quota")

        forgehttp.http_json = boom
        with self.assertRaises(forgehttp.RateLimitError):
            upstream.resolve_head(self.repo, self.dir)


@tests.ONLINE
class TestCompare(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.repo = parse_repo("https://github.com/o/n")
        self.payload: object = None
        self._orig = (forgehttp.http_json, forgehttp.http_text)
        forgehttp.http_json = lambda url: self.payload
        forgehttp.http_text = _no_network

    def tearDown(self):
        forgehttp.http_json, forgehttp.http_text = self._orig
        self.tmp.cleanup()

    def test_list_directory_reads_one_tree(self):
        seen: list[str] = []

        def answer(url):
            seen.append(url)
            return {
                "truncated": False,
                "tree": [
                    {"path": "b.xml", "type": "blob"},
                    {"path": "a.xml", "type": "blob"},
                    {"path": "sub", "type": "tree"},
                ],
            }

        forgehttp.http_json = answer
        self.assertEqual(
            upstreamtree.list_directory(self.repo, "abc", "hash/", self.dir), ["a.xml", "b.xml"]
        )
        self.assertTrue(seen[0].endswith("/repos/o/n/git/trees/abc:hash"))
        # Cached: offline, the same answer without a request.
        self.assertEqual(
            upstreamtree.list_directory(self.repo, "abc", "hash", self.dir, offline=True),
            ["a.xml", "b.xml"],
        )
        self.assertEqual(len(seen), 1)
        forgehttp.http_json = lambda url: {"truncated": True, "tree": []}
        self.assertIsNone(upstreamtree.list_directory(self.repo, "def", "hash", self.dir))
        gitlab = parse_repo("https://gitlab.com/o/n")
        self.assertIsNone(upstreamtree.list_directory(gitlab, "abc", "hash", self.dir))

    def test_renamed_file_carries_previous_path(self):
        self.payload = {
            "files": [
                {
                    "status": "renamed",
                    "filename": "src/new.cpp",
                    "previous_filename": "old.cpp",
                },
                {"status": "modified", "filename": "a.c"},
            ]
        }
        result = upstreamtree.compare(self.repo, "a", "b", self.dir)
        self.assertFalse(result.truncated)
        self.assertEqual(upstreamtree.find_renamed(result, "old.cpp"), "src/new.cpp")

    def test_no_rename_returns_none(self):
        self.payload = {"files": [{"status": "modified", "filename": "a.c"}]}
        result = upstreamtree.compare(self.repo, "a", "b", self.dir)
        self.assertIsNone(upstreamtree.find_renamed(result, "old.cpp"))

    def test_truncated_at_github_cap(self):
        self.payload = {
            "files": [
                {"status": "modified", "filename": f"f{i}.c"} for i in range(300)
            ]
        }
        self.assertTrue(upstreamtree.compare(self.repo, "a", "b", self.dir).truncated)

    def test_missing_comparison_is_empty_and_truncated(self):
        self.payload = None
        result = upstreamtree.compare(self.repo, "a", "b", self.dir)
        self.assertEqual(result.files, [])
        self.assertTrue(result.truncated)

    def test_gitlab_diffs_shape(self):
        repo = parse_repo("https://gitlab.com/g/p")
        self.payload = {
            "diffs": [
                {
                    "new_path": "new.c",
                    "old_path": "old.c",
                    "renamed_file": True,
                    "new_file": False,
                    "deleted_file": False,
                }
            ]
        }
        result = upstreamtree.compare(repo, "a", "b", self.dir)
        self.assertEqual(upstreamtree.find_renamed(result, "old.c"), "new.c")

    def test_commits_touching_counts_the_commits_after_the_pin(self):
        """Listing from the pin counted its history: freeintv's pin on HEAD
        scored 26 commits of drift."""
        served = {
            "commits/base": {"commit": {"committer": {"date": "2026-01-01T00:00:00Z"}}},
        }
        listing = [{"sha": "1"}, {"sha": "2"}, {"sha": "base"}]
        seen: list[str] = []

        def answer(url):
            seen.append(url)
            for key, value in served.items():
                if url.endswith(key):
                    return value
            return listing

        forgehttp.http_json = answer
        self.assertEqual(
            upstream.commits_touching(self.repo, "a.c", "base", self.dir, head="tip"), 2
        )
        self.assertTrue(any("since=2026-01-01" in url for url in seen))
        self.assertEqual(
            upstream.commits_touching(self.repo, "a.c", "tip", self.dir, head="tip"), 0
        )

    def test_commits_touching_is_recounted_once_stale(self):
        """The list grows with every push: cached for good, the triage drift
        score stayed at what the first run counted."""
        import os as _os

        served = {
            "commits/base": {"commit": {"committer": {"date": "2026-01-01T00:00:00Z"}}},
        }
        listing = [{"sha": "1"}]

        def answer(url):
            for key, value in served.items():
                if url.endswith(key):
                    return value
            return list(listing)

        forgehttp.http_json = answer
        self.assertEqual(upstream.commits_touching(self.repo, "a.c", "base", self.dir), 1)
        for cached in (Path(self.dir) / "_api").glob("*.json"):
            stale = _os.path.getmtime(cached) - upstream.MOVING_TTL - 1
            _os.utime(cached, (stale, stale))
        listing.extend([{"sha": "2"}, {"sha": "3"}])
        self.assertEqual(upstream.commits_touching(self.repo, "a.c", "base", self.dir), 3)

    def test_a_missing_tag_is_asked_again_once_stale(self):
        """A profile written on release day asked for v2.0 before it was
        pushed. The 404 was cached for good and the profile was never seen
        as frozen on its tag."""
        import os as _os

        answers: list = [None]

        def answer(url):
            return answers[-1]

        forgehttp.http_json = answer
        self.assertIsNone(upstream.tag_commit(self.repo, "v2.0", self.dir))
        for cached in (Path(self.dir) / "_api").glob("*.json"):
            stale = _os.path.getmtime(cached) - upstream.MOVING_TTL - 1
            _os.utime(cached, (stale, stale))
        answers.append({"object": {"type": "commit", "sha": "rel"}})
        self.assertEqual(upstream.tag_commit(self.repo, "v2.0", self.dir), "rel")
        # Found, the answer is kept however old it gets.
        for cached in (Path(self.dir) / "_api").glob("*.json"):
            _os.utime(cached, (0, 0))
        answers.append({"object": {"type": "commit", "sha": "moved"}})
        self.assertEqual(upstream.tag_commit(self.repo, "v2.0", self.dir), "rel")


@tests.ONLINE
class TestGitlabTree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.repo = upstream.parse_repo("https://gitlab.com/g/p")
        self.pages: dict[int, object] = {}
        self._orig = (forgehttp.http_json, forgehttp.http_text)

        def fake(url):
            page = int(url.rsplit("page=", 1)[1])
            payload = self.pages.get(page)
            if payload == "boom":
                raise forgehttp.UpstreamError(url)
            return payload

        forgehttp.http_json = fake

    def tearDown(self):
        forgehttp.http_json, forgehttp.http_text = self._orig
        self.tmp.cleanup()

    def _blobs(self, *names):
        return [{"type": "blob", "path": name} for name in names]

    def test_single_page_is_complete(self):
        self.pages[1] = self._blobs("src/a.c", "src/b.c") + [
            {"type": "tree", "path": "src"}
        ]
        paths, truncated = upstreamtree.list_tree(self.repo, "sha", self.dir)
        self.assertEqual(paths, ["src/a.c", "src/b.c"])
        self.assertFalse(truncated)

    def test_pages_accumulate_until_a_short_one(self):
        self.pages[1] = self._blobs(
            *[f"f{i}.c" for i in range(upstreamtree.TREE_PAGE_SIZE)]
        )
        self.pages[2] = self._blobs("last.c")
        paths, truncated = upstreamtree.list_tree(self.repo, "sha", self.dir)
        self.assertEqual(len(paths), upstreamtree.TREE_PAGE_SIZE + 1)
        self.assertIn("last.c", paths)
        self.assertFalse(truncated)

    def test_unreadable_page_reports_truncation(self):
        self.pages[1] = self._blobs(
            *[f"f{i}.c" for i in range(upstreamtree.TREE_PAGE_SIZE)]
        )
        self.pages[2] = None
        paths, truncated = upstreamtree.list_tree(self.repo, "sha", self.dir)
        self.assertEqual(len(paths), upstreamtree.TREE_PAGE_SIZE)
        self.assertTrue(truncated)

    def test_gitlinks_of_a_truncated_listing_raise(self):
        """A lost page read as "no submodule there"."""
        self.pages[1] = [{"type": "commit", "path": "core", "id": "c" * 40}] + self._blobs(
            *[f"f{i}.c" for i in range(upstreamtree.TREE_PAGE_SIZE - 1)]
        )
        self.pages[2] = None
        with self.assertRaises(forgehttp.TruncatedListingError):
            upstreamtree.list_gitlinks(self.repo, "sha", self.dir)

    def test_gitlinks_of_a_whole_listing(self):
        self.pages[1] = [{"type": "commit", "path": "core", "id": "c" * 40}]
        self.assertEqual(upstreamtree.list_gitlinks(self.repo, "sha", self.dir), {"core": "c" * 40})


@tests.ONLINE
class TestGiteaCommitAt(unittest.TestCase):
    """Gitea and Forgejo ignore `until` and answer with the tip: the date
    pin of a Codeberg view was the tip of the day of the first fetch."""

    PAGES = {
        1: [{"sha": f"t{i}", "commit": {"committer": {"date": "2026-07-04T10:00:00+02:00"}}}
            for i in range(50)],
        2: [
            {"sha": "late", "commit": {"committer": {"date": "2026-03-24T05:00:00+02:00"}}},
            {"sha": "pin", "commit": {"committer": {"date": "2026-03-17T19:49:15+08:00"}}},
        ],
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.urls: list[str] = []
        original = forgehttp.http_json

        def fake(url):
            self.urls.append(url)
            self.assertNotIn("until=", url)
            page = int(url.rsplit("page=", 1)[1])
            return self.PAGES.get(page, [])

        forgehttp.http_json = fake
        self.addCleanup(setattr, forgehttp, "http_json", original)

    def test_the_first_commit_by_the_cutoff(self):
        repo = parse_repo("https://codeberg.org/iyzsong/gam4980")
        sha = upstream.resolve_commit_at(repo, "2026-03-23", self.tmp.name)
        self.assertEqual(sha, "pin")
        self.assertEqual(len(self.urls), 2)

    def test_a_date_before_the_history_resolves_nothing(self):
        repo = parse_repo("https://codeberg.org/iyzsong/gam4980")
        self.assertIsNone(
            upstream.resolve_commit_at(repo, "2020-01-01", self.tmp.name)
        )



@tests.ONLINE
class TestCurrentSlug(unittest.TestCase):
    """The name a forge answers under, read from the repository payload."""

    def test_github_and_gitlab_payloads(self):
        answers = {
            "https://api.github.com/repos/AloysHF/NicaiEmu": {
                "full_name": "AloysHF/CoolbarEmu"
            },
            "https://gitlab.com/api/v4/projects/g%2Fsub%2Fp": {
                "path_with_namespace": "g/sub/p"
            },
        }
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(forgehttp, "http_json", side_effect=answers.get):
            github = parse_repo("https://github.com/AloysHF/NicaiEmu")
            gitlab = parse_repo("https://gitlab.com/g/sub/p")
            self.assertEqual(upstream.current_slug(github, tmp), "AloysHF/CoolbarEmu")
            self.assertEqual(upstream.current_slug(gitlab, tmp), "g/sub/p")
            self.assertIsNone(
                upstream.current_slug(parse_repo("https://github.com/a/b"), tmp)
            )



class TestNewestTag(unittest.TestCase):
    """GitHub's REST tag list is sorted by name: nesoid lists 2.5 before
    2.5-4, so the first entry was reported as the latest tag."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = make_repo("github.com", "o", "n")
        self.saved = (upstream._github_graphql, upstream.list_tags)
        upstream.list_tags = lambda repo, cache, offline=False: ["2.5", "2.5-4"]

    def tearDown(self):
        upstream._github_graphql, upstream.list_tags = self.saved
        self.tmp.cleanup()

    def test_commit_date_order_wins(self):
        upstream._github_graphql = lambda *a: {
            "data": {"repository": {"refs": {"nodes": [{"name": "2.5-4"}]}}}
        }
        self.assertEqual(upstream.newest_tag(self.repo, self.tmp.name), "2.5-4")

    def test_without_a_token_the_forge_order_stays(self):
        upstream._github_graphql = lambda *a: None
        self.assertEqual(upstream.newest_tag(self.repo, self.tmp.name), "2.5")


@tests.ONLINE
class TestNamedTagCommit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = forgehttp.http_json

    def tearDown(self):
        forgehttp.http_json = self.saved
        self.tmp.cleanup()

    def test_gitlab_tag_is_asked_by_name(self):
        asked = []

        def answer(url):
            asked.append(url)
            return {"name": "1.2.35", "commit": {"id": "c74fc36"}}

        forgehttp.http_json = answer
        repo = parse_repo("https://gitlab.com/jengun/sdltrs")
        self.assertEqual(upstream.tag_commit(repo, "1.2.35", self.tmp.name), "c74fc36")
        self.assertTrue(asked[0].endswith("/repository/tags/1.2.35"))


@tests.ONLINE
class TestForkBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = forgehttp.http_json

    def tearDown(self):
        forgehttp.http_json = self.saved
        self.tmp.cleanup()

    def test_the_merge_base_github_names(self):
        asked = []

        def answer(url):
            asked.append(url)
            return {"merge_base_commit": {"sha": "base"}, "status": "diverged"}

        forgehttp.http_json = answer
        up, fork = make_repo("github.com", "o", "up"), make_repo("github.com", "f", "port")
        self.assertEqual(upstreamtree.fork_base(up, "tip", fork, "head", self.tmp.name), "base")
        self.assertTrue(asked[0].endswith("/repos/o/up/compare/tip...f:port:head"))

    def test_no_network_is_none(self):
        forgehttp.http_json = lambda url: None
        up, fork = make_repo("github.com", "o", "up"), make_repo("github.com", "f", "port")
        self.assertIsNone(upstreamtree.fork_base(up, "tip", fork, "head", self.tmp.name))


def _tarball(files: dict[str, str]) -> bytes:
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@tests.ONLINE
class TestGitlabDirectoryArchive(unittest.TestCase):
    """One archive request fills the per-file cache of a GitLab directory."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = parse_repo("https://gitlab.com/g/p")
        top = "p-abc-sys/"
        self.body = _tarball({
            top + "sys/a/system.ini": "[system]\n",
            top + "sys/b/system.ini": "[core.x]\n",
            top + "other/c.txt": "outside",
        })

    def test_files_land_in_the_cache_fetch_file_reads(self):
        calls = []
        with mock.patch.object(forgehttp, "fetch_body", side_effect=lambda url: calls.append(url) or self.body):
            held = upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name)
        self.assertEqual(held, {"sys/a/system.ini", "sys/b/system.ini"})
        self.assertEqual(len(calls), 1)
        self.assertIn("archive.tar.gz?sha=abc&path=sys", calls[0])
        with mock.patch.object(forgehttp, "http_text", side_effect=_no_network):
            lines = upstream.fetch_file(self.repo, "abc", "sys/b/system.ini", self.tmp.name, offline=True)
        self.assertEqual(lines, ["[core.x]"])

    def test_a_second_run_reads_the_index_offline(self):
        with mock.patch.object(forgehttp, "fetch_body", return_value=self.body):
            upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name)
        with mock.patch.object(forgehttp, "fetch_body", side_effect=_no_network):
            held = upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name, offline=True)
        self.assertEqual(held, {"sys/a/system.ini", "sys/b/system.ini"})

    def test_offline_without_index_knows_nothing(self):
        with mock.patch.object(forgehttp, "fetch_body", side_effect=_no_network):
            self.assertIsNone(upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name, offline=True))

    def test_other_forges_are_left_to_per_file_reads(self):
        github = parse_repo("https://github.com/o/r")
        with mock.patch.object(forgehttp, "fetch_body", side_effect=_no_network):
            self.assertIsNone(upstreamtree.cache_gitlab_directory(github, "abc", "sys", self.tmp.name))

    def test_a_refused_api_falls_back_to_git(self):
        refused = forgehttp.RateLimitError("429", "gitlab.com")
        with mock.patch.object(forgehttp, "fetch_body", side_effect=refused), \
                mock.patch.object(upstreamtree, "_sparse_git_files", return_value={"sys/a/system.ini": "x"}) as git:
            held = upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name)
        self.assertEqual(held, {"sys/a/system.ini"})
        git.assert_called_once()

    def test_an_archive_over_the_cap_falls_back_to_git(self):
        # Recalbox 10.1.2 ships its bundled roms beside each system.ini:
        # the archive of the systems directory is about 246 MB.
        chunk = bytes(65536)
        endless = mock.Mock(read=lambda size=-1: chunk)
        with mock.patch.object(urllib.request, "urlopen", return_value=contextlib.nullcontext(endless)), \
                mock.patch.object(forgehttp, "_exhausted_hosts", set()), \
                mock.patch.object(upstreamtree, "_sparse_git_files", return_value={"sys/a/system.ini": "x"}) as git:
            held = upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name)
        self.assertEqual(held, {"sys/a/system.ini"})
        git.assert_called_once()

    def test_another_value_error_does_not_reach_git(self):
        with mock.patch.object(forgehttp, "fetch_body", side_effect=ValueError("not a size")), \
                mock.patch.object(upstreamtree, "_sparse_git_files") as git, \
                self.assertRaises(ValueError):
            upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name)
        git.assert_not_called()

    def test_an_empty_archive_is_an_error_not_an_empty_directory(self):
        with mock.patch.object(forgehttp, "fetch_body", return_value=_tarball({"p/other/x": "y"})), \
                self.assertRaises(forgehttp.UpstreamError):
            upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name)


@tests.ONLINE
class TheGitFallbackReadsTextOnly(unittest.TestCase):
    """The sparse checkout read every entry as text, following links: a
    repository could point one at a file of this machine, and Recalbox's
    bundled roms went into the cache, 800 MB a pin."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = parse_repo("https://gitlab.com/g/p")
        self.secret = Path(self.tmp.name) / "secret.txt"
        self.secret.write_text("local secret\n")

    def _checkout(self, args, cwd=None, **_options):
        if args[0] == "checkout":
            root = Path(cwd) / "sys"
            (root / "a").mkdir(parents=True)
            (root / "a" / "system.ini").write_text("[system]\n")
            (root / "a" / "link.ini").symlink_to(self.secret)
            (root / "a" / "game.bin").write_bytes(b"ROM\0DATA")
            (root / "a" / "long.txt").write_text("x" * (upstreamtree.MAX_SPARSE_TEXT + 1))
        return mock.Mock(returncode=0, stderr="")

    def _files(self) -> dict:
        with mock.patch.object(upstreamtree, "_git", side_effect=self._checkout):
            return upstreamtree._sparse_git_files(self.repo, "abc", "sys", self.tmp.name)

    def test_a_link_a_binary_and_an_oversized_file_are_listed_unread(self):
        self.assertEqual(self._files(), {
            "sys/a/game.bin": None,
            "sys/a/link.ini": None,
            "sys/a/long.txt": None,
            "sys/a/system.ini": "[system]\n",
        })

    def test_only_what_was_read_reaches_the_cache(self):
        refused = forgehttp.RateLimitError("429", "gitlab.com")
        with mock.patch.object(forgehttp, "fetch_body", side_effect=refused), \
                mock.patch.object(upstreamtree, "_git", side_effect=self._checkout):
            held = upstreamtree.cache_gitlab_directory(self.repo, "abc", "sys", self.tmp.name)
        self.assertEqual(
            held, {"sys/a/game.bin", "sys/a/link.ini", "sys/a/long.txt", "sys/a/system.ini"}
        )
        cached = {
            path for path in held
            if upstream.cache_path(self.tmp.name, self.repo, "abc", path).is_file()
        }
        self.assertEqual(cached, {"sys/a/system.ini"})

    def test_text_past_the_response_cap_stops_the_read(self):
        with mock.patch.object(forgehttp, "MAX_RESPONSE_SIZE", 4), \
                self.assertRaises(forgehttp.ResponseTooLargeError):
            self._files()

    def test_a_fetch_that_never_ends_is_an_upstream_error(self):
        import subprocess

        stuck = subprocess.TimeoutExpired(["git", "fetch"], 1)
        with mock.patch.object(subprocess, "run", side_effect=stuck), \
                self.assertRaises(forgehttp.UpstreamError):
            upstreamtree._sparse_git_files(self.repo, "abc", "sys", self.tmp.name)


if __name__ == "__main__":
    unittest.main()
