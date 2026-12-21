import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "extension"))
import publish  # noqa: E402

ENV = {k: "x" for k in publish.REQUIRED} | {"CWS_PUBLISHER_ID": "pub", "CWS_EXTENSION_ID": "ext"}


class FakeApi:
    def __init__(self, upload_state="SUCCEEDED", polls=(), publish_state="PENDING_REVIEW"):
        self.calls = []
        self.upload_state, self.polls, self.publish_state = upload_state, list(polls), publish_state

    def __call__(self, method, url, *, data=None, headers=None):
        self.calls.append((method, url))
        if url == publish.TOKEN_URL:
            return {"access_token": "tok"}
        assert headers["Authorization"] == "Bearer tok"
        if url.endswith(":upload"):
            assert "/upload/v2/publishers/pub/items/ext:upload" in url and data == b"zip"
            return {"uploadState": self.upload_state}
        if url.endswith(":fetchStatus"):
            return {"lastAsyncUploadState": self.polls.pop(0)}
        if url.endswith(":publish"):
            return {"state": self.publish_state}
        raise AssertionError(url)


class PublishTests(unittest.TestCase):
    def run_publish(self, api, **kw):
        orig = publish._request
        publish._request = api
        try:
            with tempfile.NamedTemporaryFile() as f:
                f.write(b"zip")
                f.flush()
                return publish.publish(f.name, ENV, poll_seconds=0, **kw)
        finally:
            publish._request = orig

    def test_upload_and_publish(self):
        api = FakeApi()
        self.assertEqual(self.run_publish(api)["state"], "PENDING_REVIEW")
        self.assertEqual([c[1].rsplit(":", 1)[-1] for c in api.calls[1:]], ["upload", "publish"])

    def test_polls_async_upload(self):
        api = FakeApi(upload_state="UPLOAD_IN_PROGRESS", polls=["IN_PROGRESS", "SUCCEEDED"])
        self.run_publish(api)
        self.assertEqual(sum(c[1].endswith(":fetchStatus") for c in api.calls), 2)

    def test_failed_upload_does_not_publish(self):
        api = FakeApi(upload_state="FAILED")
        with self.assertRaises(publish.PublishError):
            self.run_publish(api)
        self.assertFalse(any(c[1].endswith(":publish") for c in api.calls))

    def test_rejected(self):
        with self.assertRaises(publish.PublishError):
            self.run_publish(FakeApi(publish_state="REJECTED"))


if __name__ == "__main__":
    unittest.main()
