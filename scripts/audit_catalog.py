#!/usr/bin/env python3
"""Audits Altair catalog manifests for stale GitHub repos, missing WinGet IDs, and URL issues."""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import threading
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def collect_apps(catalog_dir: Path) -> list[dict]:
    apps: list[dict] = []
    curated = catalog_dir / "curated.toml"
    if curated.is_file():
        apps.extend(tomllib.loads(curated.read_text(encoding="utf-8")).get("apps", []))
    apps_dir = catalog_dir / "apps"
    if apps_dir.is_dir():
        for file in sorted(apps_dir.glob("*.toml")):
            data = tomllib.loads(file.read_text(encoding="utf-8"))
            if "apps" in data:
                apps.extend(data["apps"])
            elif "slug" in data:
                apps.append(data)
    return apps


def check_offline_issues(apps: list[dict]) -> list[dict[str, str]]:
    issues: list[dict[str, str]] = []
    for app in apps:
        slug = str(app.get("slug", "")).strip()
        homepage = str(app.get("homepage", "")).strip()
        if not homepage.startswith("https://"):
            issues.append({"slug": slug, "kind": "invalid_homepage", "detail": homepage or "<empty>"})
        repo_url = app.get("repository")
        if repo_url is not None and str(repo_url).strip() and not str(repo_url).strip().startswith("https://"):
            issues.append({"slug": slug, "kind": "invalid_repository_url", "detail": str(repo_url).strip()})
        gh_repo = str((app.get("sources") or {}).get("github_repo") or "").strip()
        if gh_repo and not GITHUB_REPO_RE.match(gh_repo):
            issues.append({"slug": slug, "kind": "malformed_github_repo", "detail": gh_repo})
    return issues


def fetch_github_repo_status(
    repo: str,
    token: str | None = None,
    timeout: int = 15,
) -> tuple[str, dict[str, str] | None]:
    """Returns ('ok'|'not_found'|'archived'|'renamed'|'rate_limited'|'error', detail)."""
    url = f"https://api.github.com/repos/{repo}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "altair-catalog-health-audit",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return "not_found", {"repo": repo, "detail": "HTTP 404"}
        if exc.code in (403, 429):
            rem = exc.headers.get("X-RateLimit-Remaining", "") if exc.headers else ""
            if exc.code == 429 or rem == "0":
                return "rate_limited", {"repo": repo, "detail": f"HTTP {exc.code} rate limit"}
        return "error", {"repo": repo, "detail": f"HTTP {exc.code}"}
    except (OSError, ValueError) as exc:
        return "error", {"repo": repo, "detail": str(exc)}

    full_name = str(data.get("full_name") or "").strip()
    if data.get("archived"):
        return "archived", {"repo": repo, "detail": f"archived ({full_name or repo})"}
    if full_name and full_name.lower() != repo.lower():
        return "renamed", {"repo": repo, "detail": f"renamed to {full_name}"}
    return "ok", None


def audit_github_repos(
    apps: list[dict],
    token: str | None,
    workers: int = 8,
    limit: int = 0,
    fetcher=fetch_github_repo_status,
) -> dict:
    repo_to_slugs: dict[str, list[str]] = {}
    for app in apps:
        slug = str(app.get("slug", "")).strip()
        gh_repo = str((app.get("sources") or {}).get("github_repo") or "").strip()
        if gh_repo and GITHUB_REPO_RE.match(gh_repo):
            repo_to_slugs.setdefault(gh_repo, []).append(slug)

    repos = sorted(repo_to_slugs)
    if limit > 0:
        repos = repos[:limit]

    stop_event = threading.Event()
    not_found: list[dict] = []
    archived: list[dict] = []
    renamed: list[dict] = []
    errors: list[dict] = []
    rate_limited = 0
    checked = 0
    lock = threading.Lock()

    def _run(repo: str) -> None:
        nonlocal rate_limited, checked
        if stop_event.is_set():
            return
        status, info = fetcher(repo, token=token)
        with lock:
            checked += 1
            slugs = repo_to_slugs.get(repo, [])
            if status == "rate_limited":
                rate_limited += 1
                stop_event.set()
            elif status == "not_found":
                not_found.append({"slugs": slugs, **(info or {"repo": repo})})
            elif status == "archived":
                archived.append({"slugs": slugs, **(info or {"repo": repo})})
            elif status == "renamed":
                renamed.append({"slugs": slugs, **(info or {"repo": repo})})
            elif status == "error":
                errors.append({"slugs": slugs, **(info or {"repo": repo})})

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        list(pool.map(_run, repos))

    return {
        "total_repos": len(repos),
        "checked_repos": checked,
        "rate_limited": rate_limited > 0,
        "not_found": sorted(not_found, key=lambda x: x["repo"].lower()),
        "archived": sorted(archived, key=lambda x: x["repo"].lower()),
        "renamed": sorted(renamed, key=lambda x: x["repo"].lower()),
        "errors": sorted(errors, key=lambda x: x["repo"].lower()),
    }


def audit_winget_enrichment(apps: list[dict], enrichment_path: Path) -> dict:
    payload = json.loads(enrichment_path.read_text(encoding="utf-8"))
    found_lower = {k.lower() for k in (payload.get("packages") or {}).keys()}
    queried_count = int(payload.get("queried_count") or 0)
    enriched_count = int(payload.get("enriched_count") or len(found_lower))

    winget_entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for app in apps:
        wid = str((app.get("sources") or {}).get("winget") or "").strip()
        slug = str(app.get("slug", "")).strip()
        if wid and wid.lower() not in seen:
            seen.add(wid.lower())
            winget_entries.append((slug, wid))

    complete = queried_count >= len(winget_entries) and enriched_count > 0
    missing: list[dict[str, str]] = []
    if complete:
        for slug, wid in sorted(winget_entries, key=lambda x: x[1].lower()):
            if wid.lower() not in found_lower:
                missing.append({"slug": slug, "winget": wid})

    return {
        "queried_count": queried_count,
        "enriched_count": enriched_count,
        "catalog_winget_count": len(winget_entries),
        "complete": complete,
        "missing": missing,
    }


def render_markdown(report: dict) -> str:
    lines = [
        "# Altair Catalog Health Audit",
        "",
        f"- **Generated:** `{report['generated_at']}`",
        f"- **Apps scanned:** `{report['apps_count']}`",
        f"- **Offline hygiene issues:** `{len(report['offline_issues'])}`",
    ]
    gh = report.get("github")
    if gh:
        lines.append(
            f"- **GitHub repos checked:** `{gh['checked_repos']}/{gh['total_repos']}`"
            + (" *(stopped early due to rate limit)*" if gh["rate_limited"] else "")
        )
        lines.append(
            f"  - 404/deleted: `{len(gh['not_found'])}` | Archived: `{len(gh['archived'])}` | Renamed: `{len(gh['renamed'])}` | Errors: `{len(gh['errors'])}`"
        )
    wg = report.get("winget")
    if wg:
        if wg["complete"]:
            lines.append(
                f"- **WinGet IDs:** `{wg['enriched_count']}/{wg['catalog_winget_count']}` resolved, **`{len(wg['missing'])}` missing**"
            )
        else:
            lines.append(
                f"- **WinGet IDs:** skipped (enrichment incomplete: queried `{wg['queried_count']}` vs `{wg['catalog_winget_count']}` catalog IDs)"
            )

    def _section(title: str, rows: list[str], limit: int = 50) -> None:
        if not rows:
            return
        lines.extend(["", f"## {title} ({len(rows)})", ""])
        lines.extend(rows[:limit])
        if len(rows) > limit:
            lines.append(f"- … and {len(rows) - limit} more (see JSON artifact)")

    _section(
        "Offline Hygiene Issues",
        [f"- `{i['slug']}` — `{i['kind']}`: `{i['detail']}`" for i in report["offline_issues"]],
    )
    if gh:
        _section(
            "Missing / 404 GitHub Repos",
            [f"- `{i['repo']}` (slugs: {', '.join(i['slugs'])}) — {i['detail']}" for i in gh["not_found"]],
        )
        _section(
            "Archived GitHub Repos",
            [f"- `{i['repo']}` (slugs: {', '.join(i['slugs'])})" for i in gh["archived"]],
        )
        _section(
            "Renamed GitHub Repos",
            [f"- `{i['repo']}` (slugs: {', '.join(i['slugs'])}) — {i['detail']}" for i in gh["renamed"]],
        )
    if wg and wg["complete"]:
        _section(
            "Missing WinGet IDs",
            [f"- `{i['slug']}` — `{i['winget']}`" for i in wg["missing"]],
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Altair catalog manifest health")
    parser.add_argument("--catalog-dir", default="catalog")
    parser.add_argument("--check-github", action="store_true")
    parser.add_argument("--github-workers", type=int, default=8)
    parser.add_argument("--github-limit", type=int, default=0)
    parser.add_argument("--winget-enrichment", default="")
    parser.add_argument("--json-out", default="dist/catalog-health.json")
    parser.add_argument("--markdown-out", default="dist/catalog-health.md")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()

    apps = collect_apps(Path(args.catalog_dir))
    report: dict = {
        "generated_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "apps_count": len(apps),
        "offline_issues": check_offline_issues(apps),
    }

    if args.check_github:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or None
        report["github"] = audit_github_repos(
            apps,
            token=token,
            workers=args.github_workers,
            limit=args.github_limit,
        )

    if args.winget_enrichment:
        enr_path = Path(args.winget_enrichment)
        if enr_path.is_file():
            report["winget"] = audit_winget_enrichment(apps, enr_path)

    md = render_markdown(report)
    json_out = Path(args.json_out)
    md_out = Path(args.markdown_out)
    json_out.parent.mkdir(parents=True, exist_ok=True)
    md_out.parent.mkdir(parents=True, exist_ok=True)
    json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_out.write_text(md, encoding="utf-8")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write(md + "\n")

    print(md)
    if args.strict:
        has_missing_gh = bool((report.get("github") or {}).get("not_found"))
        has_missing_wg = bool((report.get("winget") or {}).get("missing"))
        if report["offline_issues"] or has_missing_gh or has_missing_wg:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
