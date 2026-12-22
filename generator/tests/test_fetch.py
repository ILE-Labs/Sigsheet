"""The mainnet fetch's offline parts: the pinned digests, the comment format, the summary kept in the repository, and
which host gets the GitHub token."""

import email.message
import io
import os
import pathlib
import unittest
import urllib.request
import urllib.response
from unittest import mock

from sigsheet_vectors.mainnet import fetch
from sigsheet_vectors.sigsheet import canonical

ROOT = pathlib.Path(__file__).resolve().parents[2] / "vectors"


class FakeWeb(urllib.request.BaseHandler):
    """Answers every request without a network, with a redirect where `redirects` has one, and records what was sent."""

    handler_order = 0

    def __init__(self, redirects: dict[str, str]):
        self.redirects, self.sent = redirects, []

    def https_open(self, req):
        self.sent.append((req.full_url, dict(req.header_items()).get("Authorization")))
        headers = email.message.Message()
        if req.full_url in self.redirects:
            headers["Location"] = self.redirects[req.full_url]
        code = 302 if "Location" in headers else 200
        response = urllib.response.addinfourl(io.BytesIO(b'{"result": null}'), headers, req.full_url, code)
        response.msg = "answered by the test"
        return response

    http_open = https_open


class FetchTest(unittest.TestCase):
    def requests(self, token: str | None, call, redirects: dict[str, str] | None = None) -> list:
        web = FakeWeb(redirects or {})
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_TOKEN"} | ({"GITHUB_TOKEN": token} if token else {})
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(urllib.request, "urlopen", urllib.request.build_opener(web).open),
            mock.patch.object(fetch.time, "sleep"),
        ):
            call()
        return web.sent

    def test_the_token_goes_to_github_s_api_and_to_no_other_host(self):
        api, elsewhere = "https://api.github.com/repos/x", "https://example.org/x"
        self.assertEqual(self.requests("t", lambda: fetch._get(api)), [(api, "Bearer t")])
        self.assertEqual(
            self.requests("t", lambda: fetch._get(api), {api: elsewhere}), [(api, "Bearer t"), (elsewhere, None)]
        )
        for url in (f"{fetch.GITHUB_RAW}/x", "https://api.github.com.example.org/x", "http://api.github.com/x"):
            self.assertEqual(self.requests("t", lambda url=url: fetch._get(url)), [(url, None)])
        self.assertEqual(self.requests("t", lambda: fetch._rpc(elsewhere, "get_transaction", [])), [(elsewhere, None)])
        self.assertEqual(self.requests(None, lambda: fetch._get(api)), [(api, None)])

    def test_pinned_digests(self):
        digests = fetch.pinned_digests(ROOT)
        self.assertEqual(
            sorted(digests),
            [f"fiber-scripts-pr34/comment-{n}.txt" for n in range(1, 5)] + ["fiber-scripts-pr34/mainnet.json"],
        )
        self.assertEqual(
            digests["fiber-scripts-pr34/mainnet.json"],
            "8563ba8dcd0d051822dd0cc21db995dc8e6a2984e900d3500068f0185a07b51e",
        )

    def test_comment_signatures(self):
        text = "0x" + "ab" * 20 + ": 0x" + "cd" * 65 + "\nnot one: 0x" + "ef" * 65
        self.assertEqual(fetch.COMMENT_SIGNATURE.findall(text), ["0x" + "cd" * 65])

    def test_the_recorded_summaries_hold_no_chain_data(self):
        for case in (fetch.R1, fetch.R2):
            e = canonical.check((ROOT / "mainnet" / case / "expected.json").read_bytes())
            self.assertEqual(
                sorted(e),
                ["files", "final_transaction_hash", "id", "messages", "outcome", "ready", "source", "unsigned_id"],
            )
            self.assertTrue(e["ready"])
        r1 = canonical.check((ROOT / "mainnet" / fetch.R1 / "expected.json").read_bytes())
        self.assertEqual(r1["final_transaction_hash"], fetch.R1_COMMITTED)
        r2 = canonical.check((ROOT / "mainnet" / fetch.R2 / "expected.json").read_bytes())
        self.assertEqual(r2["final_transaction_hash"], fetch.R2_COMMITTED)


if __name__ == "__main__":
    unittest.main()
