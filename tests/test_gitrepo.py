"""Reading git branches without checking out (git and dulwich backends), local_scan
--git-branches, and the temporary clone github_scan/gitlab_scan --clone scan from."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1 import gitrepo, scanner  # noqa: E402
from n0s1.controllers import git_clone  # noqa: E402
from n0s1.controllers.local_filesystem_controller import LocalController  # noqa: E402

SAMPLE_MATCH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"   # GitHub PAT shape, not a real token
HAS_GIT = shutil.which("git") is not None
BACKENDS = ["git", "dulwich"] if HAS_GIT else ["dulwich"]


def _git(cwd, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false",
                    "-c", "init.defaultBranch=main", *args], cwd=cwd, check=True, capture_output=True)


def _commit(repo, files, message):
    for rel, text in files.items():
        p = Path(repo) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", message)


def make_repo(root):
    """main: a.txt, d/b.txt; feature: + d/secret.txt; origin/stale: main's commit."""
    repo = os.path.join(root, "repo")
    os.makedirs(repo)
    _git(repo, "init", "-q")
    _commit(repo, {"a.txt": "hello\n", "d/b.txt": "bee\n", "node_modules/x.js": "x\n"}, "one")
    _git(repo, "checkout", "-qb", "feature")
    _commit(repo, {"d/secret.txt": f"token = {SAMPLE_MATCH}\n"}, "two")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "update-ref", "refs/remotes/origin/stale", "refs/heads/main")
    return repo


@unittest.skipUnless(HAS_GIT, "git is needed to build the test repositories")
class BackendTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo_path = make_repo(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def on_each_backend(self, check):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                repo = gitrepo.open_repo(self.repo_path, backend=backend)
                try:
                    self.assertEqual(repo.backend, backend)
                    check(repo)
                finally:
                    repo.close()

    def test_branches_default_first(self):
        def check(repo):
            names = [b.name for b in gitrepo.select_branches(repo)]
            self.assertEqual(names, ["main", "feature", "origin/stale"])
        self.on_each_backend(check)

    def test_strip_remote_merges_same_names(self):
        def check(repo):
            names = [b.name for b in gitrepo.select_branches(repo, strip_remote=True)]
            self.assertEqual(names, ["main", "feature", "stale"])
        self.on_each_backend(check)

    def test_branch_filter_and_default(self):
        def check(repo):
            pick = lambda f: [b.name for b in gitrepo.select_branches(repo, branch_filter=f)]
            self.assertEqual(pick(["default"]), ["main"])
            self.assertEqual(pick(["feature", "nope"]), ["feature"])
        self.on_each_backend(check)

    def test_each_file_version_once_with_its_branches(self):
        def check(repo):
            files = {f.path: f for f in gitrepo.iter_branch_files(repo)}
            self.assertEqual(files["a.txt"].branches, ["main", "feature", "origin/stale"])
            self.assertEqual(files["d/secret.txt"].branches, ["feature"])
            self.assertEqual(files["a.txt"].data, b"hello\n")
            self.assertEqual(files["a.txt"].blob_id, gitrepo.git_blob_id(b"hello\n"))
        self.on_each_backend(check)

    def test_prefix_excluded_skip_and_max_size(self):
        def check(repo):
            paths = lambda **kw: sorted(f.path for f in gitrepo.iter_branch_files(repo, **kw))
            self.assertEqual(paths(prefix="d"), ["d/b.txt", "d/secret.txt"])
            self.assertNotIn("node_modules/x.js",
                             paths(excluded=lambda p: p.split("/")[0] == "node_modules"))
            self.assertNotIn("a.txt", paths(skip=lambda p, blob: p == "a.txt"))
            self.assertEqual(paths(max_size=1), [])
        self.on_each_backend(check)

    def test_worktree_with_git_file_and_bare_repo(self):
        worktree = os.path.join(self.tmp, "wt")
        _git(self.repo_path, "worktree", "add", "-q", worktree, "feature")
        bare = os.path.join(self.tmp, "bare.git")
        _git(self.tmp, "clone", "-q", "--bare", self.repo_path, bare)
        self.assertTrue(os.path.isfile(os.path.join(worktree, ".git")))
        self.assertTrue(gitrepo.is_bare_repo_dir(bare))
        for backend in BACKENDS:
            for path, head in ((worktree, "feature"), (bare, "main")):
                with self.subTest(backend=backend, path=path):
                    repo = gitrepo.open_repo(path, backend=backend)
                    try:
                        self.assertEqual(gitrepo.select_branches(repo)[0].name, head)
                    finally:
                        repo.close()

    def test_find_repo_root(self):
        self.assertEqual(gitrepo.find_repo_root(os.path.join(self.repo_path, "d")), self.repo_path)
        self.assertIsNone(gitrepo.find_repo_root(tempfile.gettempdir() + "/../" * 10))


@unittest.skipUnless(HAS_GIT, "git is needed to build the test repositories")
class LocalGitBranchesTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo_path = make_repo(self.tmp)
        Path(self.repo_path, "a.txt").write_text("edited, not committed\n")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _git_tickets(self, path, backend, **config):
        c = LocalController()
        c.log_message = lambda *a, **k: None
        c.set_config({"scan_path": path, "git_branches": True, **config})
        with patch.dict(os.environ, {gitrepo.BACKEND_ENV: backend}):
            return {t["url"]: t["git"] for t in c.get_data() if "git" in t}

    def test_scans_branch_versions_not_in_the_worktree(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                tickets = self._git_tickets(self.tmp, backend)
                # a.txt is edited in the worktree, so main's version is scanned too; d/b.txt is
                # unchanged (skipped); node_modules is excluded by default.
                self.assertEqual(sorted(tickets), [f"{self.repo_path}@feature:d/secret.txt",
                                                   f"{self.repo_path}@main:a.txt"])
                self.assertEqual(tickets[f"{self.repo_path}@main:a.txt"]["branches"],
                                 ["main", "feature", "origin/stale"])

    def test_subfolder_of_a_repo_scans_that_subfolder_on_every_branch(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                tickets = self._git_tickets(os.path.join(self.repo_path, "d"), backend)
                self.assertEqual(list(tickets), [f"{self.repo_path}@feature:d/secret.txt"])

    def test_off_by_default(self):
        c = LocalController()
        c.log_message = lambda *a, **k: None
        c.set_config({"scan_path": self.tmp})
        self.assertFalse(any("git" in t for t in c.get_data()))

    def test_scanner_reports_secret_only_on_a_branch(self):
        os.environ.pop("N0S1_TOKEN", None)
        report = scanner.SecretScanner(target="local_scan", scan_path=self.tmp, git_branches=True,
                                       report_file=os.path.join(self.tmp, "r.json")).scan()
        (finding,) = report["findings"].values()
        self.assertEqual(finding["url"], f"{self.repo_path}@feature:d/secret.txt#L1")
        self.assertEqual(finding["details"]["git"]["branches"], ["feature"])
        self.assertEqual(finding["details"]["git"]["path"], "d/secret.txt")


class _FakePlatform:
    def __init__(self):
        self.logs = []

    def log_message(self, message, level=None):
        self.logs.append(message)

    def pack_data(self, data, url):
        return {"ticket": {"file": {"name": "file", "data": data, "data_type": "str"}}, "url": url}


@unittest.skipUnless(HAS_GIT, "git is needed to build the test repositories")
class CloneTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo_path = make_repo(self.tmp)
        self.url = Path(self.repo_path).as_uri()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_clone_scans_every_branch_and_cleans_up(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend), patch.dict(os.environ, {gitrepo.BACKEND_ENV: backend}):
                created = []
                real_mkdtemp = tempfile.mkdtemp

                def mkdtemp(**kw):
                    created.append(real_mkdtemp(**kw))
                    return created[-1]

                with patch.object(gitrepo.tempfile, "mkdtemp", mkdtemp):
                    tickets = list(git_clone.iter_cloned_files(
                        _FakePlatform(), self.url, "x-access-token", "tok", branch=None,
                        url_for=lambda b, p: f"https://web/{b}/{p}"))
                urls = {t["finding_id_url"]: t["git"]["branches"] for t in tickets}
                # A clone holds the source's branches, not its own remote-tracking refs.
                self.assertEqual(urls["https://web/main/a.txt"], ["main", "feature"])
                self.assertEqual(urls["https://web/feature/d/secret.txt"], ["feature"])
                # The clickable URL is the permalink at the commit scanned.
                by_path = {t["git"]["path"]: t for t in tickets}
                feature_sha = self.head("feature")
                self.assertEqual(by_path["d/secret.txt"]["url"], f"https://web/{feature_sha}/d/secret.txt")
                self.assertEqual(by_path["d/secret.txt"]["git"]["commit"], feature_sha)
                self.assertEqual(by_path["a.txt"]["url"], f"https://web/{self.head('main')}/a.txt")
                self.assertEqual(len(created), 1)
                self.assertFalse(os.path.exists(created[0]))

    def test_token_is_not_written_to_the_clone(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                with gitrepo.cloned_repo(self.url, username="u", token="SeCrEtToKeN",
                                         backend=backend) as repo:
                    for dirpath, _, filenames in os.walk(repo.path):
                        for name in filenames:
                            with open(os.path.join(dirpath, name), "rb") as f:
                                self.assertNotIn(b"SeCrEtToKeN", f.read(), name)

    def head(self, branch):
        return subprocess.run(["git", "rev-parse", branch], cwd=self.repo_path, capture_output=True,
                              text=True, check=True).stdout.strip()

    def test_branch_filter(self):
        tickets = list(git_clone.iter_cloned_files(_FakePlatform(), self.url, "u", None,
                                                   url_for=lambda b, p: f"{b}/{p}", branch="default"))
        self.assertEqual(sorted(t["finding_id_url"] for t in tickets),
                         ["main/a.txt", "main/d/b.txt", "main/node_modules/x.js"])

    def test_permalink_path_is_percent_encoded(self):
        _commit(self.repo_path, {"my dir/a #1.txt": "x\n"}, "three")
        (ticket,) = [t for t in git_clone.iter_cloned_files(
            _FakePlatform(), self.url, "u", None, url_for=lambda b, p: f"https://web/{b}/{p}",
            branch="main") if t["git"]["path"] == "my dir/a #1.txt"]
        self.assertEqual(ticket["url"], f"https://web/{self.head('main')}/my%20dir/a%20%231.txt")
        self.assertEqual(ticket["finding_id_url"], "https://web/main/my dir/a #1.txt")

    def test_clone_failure_is_logged_without_the_token(self):
        platform = _FakePlatform()
        for backend in BACKENDS:
            with patch.dict(os.environ, {gitrepo.BACKEND_ENV: backend}):
                tickets = list(git_clone.iter_cloned_files(
                    platform, Path(self.tmp, "missing").as_uri(), "u", "SeCrEtToKeN",
                    url_for=lambda b, p: p))
            self.assertEqual(tickets, [])
        errors = [m for m in platform.logs if m.startswith("Unable to clone")]
        self.assertEqual(len(errors), len(BACKENDS))
        self.assertFalse(any("SeCrEtToKeN" in m for m in platform.logs))



@unittest.skipUnless(HAS_GIT, "git is needed to build the test repositories")
class PlatformCloneModeTest(unittest.TestCase):
    """--clone in the GitHub and GitLab controllers: files come from the clone, not the API."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo_path = make_repo(self.tmp)
        self.url = Path(self.repo_path).as_uri()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _scan(self, controller, config):
        controller.log_message = lambda *a, **k: None
        controller.set_config(config)
        with patch.object(gitrepo, "clone", wraps=gitrepo.clone) as clone:
            urls = sorted(t["url"] for t in controller.get_data())
        (call,) = clone.call_args_list
        return urls, call

    def test_github(self):
        from unittest.mock import MagicMock
        from n0s1.controllers.github_controller import GitHubController
        repo = MagicMock(clone_url=self.url, html_url="https://github.com/o/r", git_url="git://github.com/o/r.git")
        client = MagicMock()
        client.get_user.return_value.get_repos.return_value = [repo]
        with patch("github.Github", return_value=client):
            urls, call = self._scan(GitHubController(), {"token": "tok", "clone": True, "branch": "feature"})
        sha = subprocess.run(["git", "rev-parse", "feature"], cwd=self.repo_path, capture_output=True,
                             text=True, check=True).stdout.strip()
        self.assertIn(f"https://github.com/o/r/blob/{sha}/d/secret.txt", urls)
        self.assertEqual((call.kwargs["username"], call.kwargs["token"]), ("x-access-token", "tok"))
        repo.get_contents.assert_not_called()
        repo.get_branches.assert_not_called()

    def test_gitlab(self):
        from unittest.mock import MagicMock
        from n0s1.controllers.gitlab_controller import GitLabController
        project = MagicMock(id=7, http_url_to_repo=self.url, web_url="https://gitlab.com/g/p",
                            path_with_namespace="g/p")
        client = MagicMock()
        client.projects.list.return_value = [project]
        client.projects.get.return_value = project
        with patch("gitlab.Gitlab", return_value=client):
            urls, call = self._scan(GitLabController(), {"token": "tok", "clone": True})
        rev = lambda b: subprocess.run(["git", "rev-parse", b], cwd=self.repo_path, capture_output=True,
                                       text=True, check=True).stdout.strip()
        self.assertIn(f"https://gitlab.com/g/p/-/blob/{rev('feature')}/d/secret.txt", urls)
        self.assertIn(f"https://gitlab.com/g/p/-/blob/{rev('main')}/a.txt", urls)
        self.assertEqual((call.kwargs["username"], call.kwargs["token"]), ("oauth2", "tok"))
        project.files.get.assert_not_called()
        project.branches.list.assert_not_called()

    def test_github_report_url_is_a_permalink_with_line_and_a_stable_id(self):
        from unittest.mock import MagicMock
        repo = MagicMock(clone_url=self.url, html_url="https://github.com/o/r", git_url="git://github.com/o/r.git")
        client = MagicMock()
        client.get_user.return_value.get_repos.return_value = [repo]
        os.environ.pop("N0S1_TOKEN", None)

        def scan():
            with patch("github.Github", return_value=client):
                s = scanner.SecretScanner(target="github_scan", api_key="tok", clone=True,
                                          report_file=os.path.join(self.tmp, "r.json"))
                s.log_message = lambda *a, **k: None
                return s.scan()

        (first,) = scan()["findings"].values()
        sha = subprocess.run(["git", "rev-parse", "feature"], cwd=self.repo_path, capture_output=True,
                             text=True, check=True).stdout.strip()
        self.assertEqual(first["url"], f"https://github.com/o/r/blob/{sha}/d/secret.txt#L1")
        self.assertEqual(first["details"]["git"]["commit"], sha)
        # A new commit on the branch that leaves the file alone: new permalink, same finding ID.
        _git(self.repo_path, "checkout", "-q", "feature")
        _commit(self.repo_path, {"other.txt": "x\n"}, "unrelated")
        (second,) = scan()["findings"].values()
        self.assertNotEqual(second["url"], first["url"])
        self.assertEqual(second["id"], first["id"])



def make_history_repo(root):
    """main: a.txt; history: secret.txt added then deleted on main; feature adds then deletes
    vendor/key.txt; old.txt changes (its first version is history only)."""
    repo = os.path.join(root, "hist")
    os.makedirs(repo)
    _git(repo, "init", "-q")
    _commit(repo, {"a.txt": "hello\n", "old.txt": "v1\n"}, "one")
    _commit(repo, {"secret.txt": f"token = {SAMPLE_MATCH}\n"}, "add secret")
    _git(repo, "rm", "-q", "secret.txt")
    _commit(repo, {"old.txt": "v2\n"}, "remove secret")
    _git(repo, "checkout", "-qb", "feature")
    _commit(repo, {"vendor/key.txt": "vendored\n"}, "vendor")
    _git(repo, "rm", "-q", "vendor/key.txt")
    _commit(repo, {"f.txt": "f\n"}, "unvendor")
    _git(repo, "checkout", "-q", "main")
    return repo


def _rev(repo, rev):
    return subprocess.run(["git", "rev-parse", rev], cwd=repo, capture_output=True, text=True,
                          check=True).stdout.strip()


@unittest.skipUnless(HAS_GIT, "git is needed to build the test repositories")
class HistoryTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo_path = make_history_repo(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _walk(self, path=None, backend="git", **kw):
        repo = gitrepo.open_repo(path or self.repo_path, backend=backend)
        try:
            branches = gitrepo.select_branches(repo)
            seen = set()
            tips = {f.path for f in gitrepo.iter_branch_files(repo, branches=branches, seen=seen)}
            history = [(f.path, f.data, f.commit, f.history,
                        gitrepo.branch_names_containing(repo, f.commit))
                       for f in gitrepo.iter_history_files(repo, branches, seen=seen, **kw)]
            return tips, history
        finally:
            repo.close()

    def test_versions_only_in_history_once_at_the_commit_adding_them(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                tips, history = self._walk(backend=backend)
                self.assertEqual(tips, {"a.txt", "old.txt", "f.txt"})
                by_path = {h[0]: h for h in history}
                self.assertEqual(sorted(by_path), ["old.txt", "secret.txt", "vendor/key.txt"])
                self.assertEqual(len(history), 3)  # each version once, tips not again
                _, data, commit, flag, branches = by_path["secret.txt"]
                self.assertEqual((commit, flag), (_rev(self.repo_path, "main~1"), True))
                self.assertIn(SAMPLE_MATCH.encode(), data)
                self.assertEqual(branches, ["main", "feature"])
                self.assertEqual(by_path["old.txt"][1], b"v1\n")
                self.assertEqual(by_path["vendor/key.txt"][4], ["feature"])

    def test_excluded_and_prefix_apply_to_history(self):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                _, history = self._walk(backend=backend, excluded=lambda p: p.startswith("vendor/"))
                self.assertNotIn("vendor/key.txt", [h[0] for h in history])
                _, history = self._walk(backend=backend, prefix="vendor")
                self.assertEqual([h[0] for h in history], ["vendor/key.txt"])

    def test_shallow_clone_history_starts_at_the_cut(self):
        shallow = os.path.join(self.tmp, "shallow")
        _git(self.tmp, "clone", "-q", "--depth", "1", "--no-single-branch",
             Path(self.repo_path).as_uri(), shallow)
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                tips, history = self._walk(path=shallow, backend=backend)
                self.assertIn("a.txt", tips)
                self.assertEqual(history, [])  # nothing older than the cut is in the clone

    def test_oversized_blob_is_skipped_without_desyncing_the_reader(self):
        big = _rev(self.repo_path, "main:a.txt")
        small = _rev(self.repo_path, "main:old.txt")
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                repo = gitrepo.open_repo(self.repo_path, backend=backend)
                try:
                    self.assertIsNone(repo.read_blob(big, max_size=2))
                    self.assertEqual(repo.read_blob(small), b"v2\n")
                finally:
                    repo.close()

    def test_local_scan_reports_the_deleted_secret_at_its_commit(self):
        os.environ.pop("N0S1_TOKEN", None)
        scan = lambda **kw: scanner.SecretScanner(target="local_scan", scan_path=self.tmp,
                                                  report_file=os.path.join(self.tmp, "r.json"), **kw).scan()
        self.assertEqual(scan(git_branches=True)["findings"], {})
        (finding,) = scan(git_history=True)["findings"].values()
        commit = _rev(self.repo_path, "main~1")
        self.assertEqual(finding["url"], f"{self.repo_path}@{commit[:12]}:secret.txt#L1")
        self.assertEqual(finding["details"]["git"],
                         {"branches": ["main", "feature"], "path": "secret.txt", "commit": commit,
                          "blob": _rev(self.repo_path, "main~1:secret.txt"), "history": True})

    def test_clone_history_links_to_the_commit_and_keeps_the_id_stable(self):
        url = Path(self.repo_path).as_uri()
        for backend in BACKENDS:
            with self.subTest(backend=backend), patch.dict(os.environ, {gitrepo.BACKEND_ENV: backend}):
                shallow = list(git_clone.iter_cloned_files(
                    _FakePlatform(), url, "u", None, url_for=lambda r, p: f"https://web/{r}/{p}"))
                self.assertFalse(any(t["git"].get("history") for t in shallow))
                tickets = [t for t in git_clone.iter_cloned_files(
                    _FakePlatform(), url, "u", None, url_for=lambda r, p: f"https://web/{r}/{p}",
                    history=True) if t["git"].get("history")]
                by_path = {t["git"]["path"]: t for t in tickets}
                commit = _rev(self.repo_path, "main~1")
                secret = by_path["secret.txt"]
                self.assertEqual(secret["url"], f"https://web/{commit}/secret.txt")
                self.assertEqual(secret["finding_id_url"], secret["url"])
                self.assertEqual(sorted(by_path), ["old.txt", "secret.txt", "vendor/key.txt"])

    def test_sdk_needs_clone_for_platform_history(self):
        for target in ("github_scan", "gitlab_scan"):
            with self.subTest(target=target):
                s = scanner.SecretScanner(target=target, api_key="x", git_history=True,
                                          report_file=os.path.join(self.tmp, "r.json"))
                with patch.object(s, "_set_controller_config") as configure:
                    with self.assertRaisesRegex(ValueError, "git_history needs clone=True"):
                        s.scan()
                    configure.assert_not_called()  # refused before connecting anywhere
                s.set(clone=True)  # set in any order: checked when the scan starts
                self.assertTrue(s.clone and s.git_history)

    def test_cli_needs_clone_for_platform_history(self):
        cli = os.path.join(os.path.dirname(__file__), "..", "src", "n0s1", "n0s1.py")
        result = subprocess.run([sys.executable, cli, "github_scan", "--git-history", "--api-key", "x"],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--git-history needs --clone", result.stderr)


if __name__ == "__main__":
    unittest.main()
