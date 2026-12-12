import logging
import os
from pathlib import Path
from typing import Iterator, Union, Dict, Any, Tuple


try:
    from . import hollow_controller as hollow_controller
except Exception:
    import n0s1.controllers.hollow_controller as hollow_controller

try:
    import decoders
except Exception:
    import n0s1.decoders as decoders

try:
    import gitrepo
except Exception:
    import n0s1.gitrepo as gitrepo


def read_file(path: str) -> str | None:
    """The file's text: UTF-8 (with or without a BOM), else any charset the decoders know, such as
    UTF-16 with or without a BOM. None for binary or unreadable files."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception:
        return None
    return decoders.file_bytes_to_text(data)


def iter_files_from_fs_map(fs_map: Dict[str, Any], log_message=None) -> Iterator[Tuple[str, str]]:
    """
    Recursively traverses a filesystem JSON map and yields (path, content)
    for each readable text file.
    """

    if not fs_map:
        return

    # Root file case
    if fs_map.get("type") == "file":
        content = read_file(fs_map["path"])
        if content is not None:
            yield fs_map["path"], content
        return

    # Files in current directory
    for file_entry in fs_map.get("files", []):
        content = read_file(file_entry["path"])
        if content is not None:
            yield file_entry["path"], content

    # Recurse into subdirectories
    for subdir in fs_map.get("subdirectories", []):
        if log_message:
            subdir_path = subdir.get("path", None)
            total_files = len(subdir.get("files", []))
            if subdir_path:
                log_message(f"Reading [{total_files}] files from directory {subdir_path} ...", logging.INFO)
        yield from iter_files_from_fs_map(subdir, log_message)


# Folders skipped by default: dependencies, build output and caches. They are large, rarely
# hold the user's own secrets, and made scans of a project folder take very long.
# .git/objects (compressed, binary) is skipped, but the rest of .git is scanned: .git/config
# can hold a token in a remote URL.
DEFAULT_EXCLUDES = frozenset({
    "node_modules", "dist", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".next", ".gradle", ".terraform",
})


def _excluded(item: Path, exclude) -> bool:
    if item.name in exclude:
        return True
    return ".git/objects" in exclude and item.name == "objects" and item.parent.name == ".git"


def excludes_for(extra=None, defaults: bool = True) -> frozenset:
    names = set(DEFAULT_EXCLUDES | {".git/objects"}) if defaults else set()
    names.update(e.strip().strip("/") for e in (extra or []) if e and e.strip())
    return frozenset(names)


def build_fs_map(path: Union[str, Path], levels: int = -1, exclude=frozenset()) -> Dict[str, Any]:
    """
    levels = -1 → no depth limit
    levels = 0 → only the current directory (no recursion)
    exclude: file/folder names to skip (see excludes_for); never applied to the root path
    Output is pure JSON-compatible (dict, list, str)
    """
    path = Path(path)

    if path.is_file():
        return {
            "type": "file",
            "name": path.name,
            "path": str(path)
        }

    if not path.is_dir():
        return {}

    result = {
        "type": "directory",
        "name": path.name,
        "path": str(path),
        "files": [],
        "subdirectories": []
    }

    if levels == 0:
        return result

    next_level = levels - 1 if levels > 0 else -1

    for item in path.iterdir():
        if _excluded(item, exclude):
            continue
        if item.is_file():
            result["files"].append({
                "name": item.name,
                "path": str(item)
            })
        elif item.is_dir():
            result["subdirectories"].append(
                build_fs_map(item, next_level, exclude)
            )

    return result


def find_repos_in_fs_map(fs_map: Dict[str, Any]) -> Iterator[str]:
    """Paths of the git repositories (worktrees, bare repos) among the mapped folders."""
    if not fs_map or fs_map.get("type") != "directory":
        return
    if fs_map.get("name") == ".git":
        return  # a repository's own folder: its parent is the repository
    path = fs_map.get("path", "")
    if path and gitrepo.is_repo_dir(path):
        yield path
        if gitrepo.is_bare_repo_dir(path):
            return  # a bare repo's folders are its objects and refs, not more repositories
    for subdir in fs_map.get("subdirectories", []):
        yield from find_repos_in_fs_map(subdir)


def _path_excluded(rel_path: str, exclude) -> bool:
    """A path inside a repository is excluded when any of its folders or its name is."""
    return any(part in exclude for part in rel_path.split("/"))


class LocalController(hollow_controller.HollowController):
    def __init__(self):
        super().__init__()
        self._exclude = excludes_for()

    def set_config(self, config=None):
        super().set_config(config)
        self._path = config.get("scan_path", "")
        self._path = os.path.expanduser(self._path or "")
        self._exclude = excludes_for(config.get("exclude"), config.get("default_excludes", True))
        self._git_history = bool(config.get("git_history", False))
        self._git_branches = bool(config.get("git_branches", False)) or self._git_history
        return self.is_connected()

    def get_name(self):
        return "LocalFilesystem"

    def is_connected(self):
        if self._path:
            if os.path.exists(self._path):
                self.log_message(f"Accessing {self.get_name()} path: [{self._path}].")
                return True
            else:
                self.log_message(f"Unable to access {self._path} in {self.get_name()}. Check your permissions and if the path exists.", logging.ERROR)
                return False
        return False

    def get_mapping(self, levels=-1, limit=None):
        if not self._path:
            return {}
        message = f"Mapping path: {self._path}"
        self.log_message(message, logging.INFO)
        if self._exclude:
            self.log_message(f"Skipping: {', '.join(sorted(self._exclude))}", logging.INFO)
        return build_fs_map(self._path, levels, self._exclude)

    def get_data(self, include_comments=False, limit=None):
        if not self._path:
            return {}

        total_files = 0
        fs_map = {}
        if self._scan_scope:
            fs_map = self._scan_scope
        else:
            fs_map = self.get_mapping()

        for file_path, file_content in iter_files_from_fs_map(fs_map, self.log_message):
            if file_path and file_content:
                file = self.pack_data(file_path, file_content)
                total_files += 1
                yield file

        message = f"Total of [{total_files}] file(s) scanned from base path: {self._path}"
        self.log_message(message, logging.INFO)

        if self._git_branches:
            yield from self._get_git_branches_data(fs_map)

    def _git_repos(self, fs_map):
        """(repo path, prefix) for every repository to scan: those inside the scan path, and the
        one holding it when the scan path is inside a repository (prefix: the scan path in it)."""
        repos = {}
        root = gitrepo.find_repo_root(self._path)
        if root:
            rel = os.path.relpath(os.path.abspath(self._path), root).replace(os.sep, "/")
            repos[root] = "" if rel == "." else rel
        for path in find_repos_in_fs_map(fs_map):
            repos.setdefault(os.path.abspath(path), "")
        return repos.items()

    def _get_git_branches_data(self, fs_map):
        """Files of every branch of every repository, read from git without checking out. Content
        identical to the working-tree file at the same path is skipped: it was just scanned. With
        git_history, then every older file version of those branches, at the commit adding it."""
        total_files = 0
        for repo_path, prefix in self._git_repos(fs_map):
            try:
                repo = gitrepo.open_repo(repo_path)
            except Exception as e:
                self.log_message(f"Unable to read git repository {repo_path}: {e}", logging.WARNING)
                continue
            try:
                branches = gitrepo.select_branches(repo)
                self.log_message(f"Scanning [{len(branches)}] branch(es) of git repository {repo_path} "
                                 f"(read with {repo.backend})", logging.INFO)
                bare = gitrepo.is_bare_repo_dir(repo_path)

                def same_as_worktree(path, blob_id):
                    if bare:
                        return False
                    try:
                        with open(os.path.join(repo_path, path), "rb") as f:
                            return gitrepo.git_blob_id(f.read(), len(blob_id)) == blob_id
                    except OSError:
                        return False

                seen = set()
                files = gitrepo.iter_branch_files(
                    repo, branches=branches, prefix=prefix, skip=same_as_worktree, seen=seen,
                    excluded=lambda path: _path_excluded(path, self._exclude),
                    log=lambda m: self.log_message(m, logging.WARNING))
                for git_file in files:
                    text = decoders.file_bytes_to_text(git_file.data)
                    if not text:
                        continue
                    total_files += 1
                    url = f"{repo_path}@{git_file.branches[0]}:{git_file.path}"
                    yield self.pack_data(url, text, git={"repo": repo_path, "path": git_file.path,
                                                         "branches": git_file.branches,
                                                         "commit": git_file.commit,
                                                         "blob": git_file.blob_id})
                if self._git_history:
                    self.log_message(f"Scanning the history of {repo_path}", logging.INFO)
                    history = gitrepo.iter_history_files(
                        repo, branches, prefix=prefix, seen=seen,
                        excluded=lambda path: _path_excluded(path, self._exclude),
                        log=lambda m: self.log_message(m, logging.WARNING))
                    for git_file in history:
                        text = decoders.file_bytes_to_text(git_file.data)
                        if not text:
                            continue
                        total_files += 1
                        url = f"{repo_path}@{git_file.commit[:12]}:{git_file.path}"
                        ticket = self.pack_data(url, text, git={
                            "repo": repo_path, "path": git_file.path, "commit": git_file.commit,
                            "blob": git_file.blob_id, "history": True})
                        ticket["git_branches_lookup"] = (
                            lambda r=repo, c=git_file.commit: gitrepo.branch_names_containing(r, c))
                        yield ticket
            finally:
                repo.close()
        self.log_message(f"Total of [{total_files}] file version(s) scanned from git that differ from the "
                         f"working tree", logging.INFO)

    def post_comment(self, issue, comment):
        message = f"Unable to post comment to {issue} using {self.get_name()}!"
        self.log_message(message, logging.ERROR)
        return False

    def pack_data(self, file_path, file_data, git=None):
        ticket_data = {
            "ticket": {
                "file": {
                    "name": "file",
                    "data": file_data,
                    "data_type": "str"
                },
            },
            "url": file_path,
            "issue_id": file_path
        }
        if git:
            ticket_data["git"] = git
        return ticket_data
