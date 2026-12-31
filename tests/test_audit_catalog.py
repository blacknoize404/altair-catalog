import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import audit_catalog as ac  # noqa: E402


class AuditCatalogTests(unittest.TestCase):
    def test_offline_issues_flags_bad_urls_and_repo_slugs(self) -> None:
        apps = [
            {
                "slug": "good-app",
                "homepage": "https://example.com",
                "repository": "https://github.com/org/repo",
                "sources": {"github_repo": "org/repo"},
            },
            {
                "slug": "bad-app",
                "homepage": "http://example.com",
                "repository": "ftp://example.com/repo",
                "sources": {"github_repo": "https://github.com/org/repo"},
            },
        ]
        issues = ac.check_offline_issues(apps)
        self.assertEqual(
            {i["kind"] for i in issues},
            {"invalid_homepage", "invalid_repository_url", "malformed_github_repo"},
        )

    def test_audit_github_repos_classifies_statuses(self) -> None:
        apps = [
            {"slug": "a", "sources": {"github_repo": "org/ok"}},
            {"slug": "b", "sources": {"github_repo": "org/gone"}},
            {"slug": "c", "sources": {"github_repo": "org/old"}},
            {"slug": "d", "sources": {"github_repo": "org/moved"}},
        ]

        def fake_fetch(repo: str, token: str | None = None):
            if repo == "org/gone":
                return "not_found", {"repo": repo, "detail": "HTTP 404"}
            if repo == "org/old":
                return "archived", {"repo": repo, "detail": "archived"}
            if repo == "org/moved":
                return "renamed", {"repo": repo, "detail": "renamed to org/new-name"}
            return "ok", None

        res = ac.audit_github_repos(apps, token=None, workers=2, fetcher=fake_fetch)
        self.assertEqual(res["total_repos"], 4)
        self.assertEqual([x["repo"] for x in res["not_found"]], ["org/gone"])
        self.assertEqual([x["repo"] for x in res["archived"]], ["org/old"])
        self.assertEqual([x["repo"] for x in res["renamed"]], ["org/moved"])
        self.assertFalse(res["rate_limited"])

    def test_audit_winget_enrichment_detects_missing_only_when_complete(self) -> None:
        apps = [
            {"slug": "foo", "sources": {"winget": "Vendor.Foo"}},
            {"slug": "bar", "sources": {"winget": "Vendor.Bar"}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "enrichment.json"
            p.write_text(
                json.dumps(
                    {
                        "queried_count": 2,
                        "enriched_count": 1,
                        "packages": {"Vendor.Foo": {"version": "1.0.0"}},
                    }
                ),
                encoding="utf-8",
            )
            res = ac.audit_winget_enrichment(apps, p)
            self.assertTrue(res["complete"])
            self.assertEqual(res["missing"], [{"slug": "bar", "winget": "Vendor.Bar"}])

            p.write_text(
                json.dumps({"queried_count": 1, "enriched_count": 1, "packages": {"Vendor.Foo": {}}}),
                encoding="utf-8",
            )
            incomplete = ac.audit_winget_enrichment(apps, p)
            self.assertFalse(incomplete["complete"])
            self.assertEqual(incomplete["missing"], [])


if __name__ == "__main__":
    unittest.main()
