"""Read every branch of a git repository straight from its objects, without checking anything out.

Two backends behind one interface (list branches, list a commit's files, read a blob):

* CliRepo runs the `git` program: fastest, used when git is installed.
* DulwichRepo uses dulwich, a git implementation in Python (a dependency of n0s1), so repos are
  read even where git is not installed.

iter_branch_files walks the files of every branch and yields each distinct (path, content) once,
with the branches it is on, so 20 branches sharing most files cost little more than one.
iter_history_files then walks every commit of those branches, oldest first, and yields each file
version no branch holds anymore, once, at the commit that introduced it: a secret committed and
deleted later is still in the history.
cloned_repo makes a bare clone (shallow, or with the whole history) of a remote repository in a
temporary folder that is removed afterwards; the token goes in an HTTP header, never in the URL
or the clone's config.
"""
import base64
import contextlib
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import tempfile
from typing import NamedTuple

MAX_BLOB_SIZE = 20 * 1024 * 1024  # bigger blobs are skipped: data or binaries, not source files
FILE_MODES = frozenset({0o100644, 0o100755, 0o100664})  # regular files; no symlinks, submodules
BACKEND_ENV = "N0S1_GIT_BACKEND"  # "git" or "dulwich", to force a backend
MIN_GIT_FOR_CLONE = (2, 31)  # GIT_CONFIG_COUNT, used to pass the token without exposing it


class GitError(Exception):
    pass


class Branch(NamedTuple):
    name: str     # main, or origin/feature for a remote-tracking branch
    ref: str      # refs/heads/main
    commit: str


class GitFile(NamedTuple):
    path: str
    blob_id: str
    branches: list  # branch names holding this exact content at this path, default branch first
    data: bytes
    commit: str = ""  # the commit of branches[0], for permalinks; for history, the one adding it
    history: bool = False  # only in the history: on no branch's latest commit anymore


def _branch_name(ref, strip_remote):
    if ref.startswith("refs/heads/"):
        return ref[len("refs/heads/"):]
    name = ref[len("refs/remotes/"):]
    if strip_remote and "/" in name:
        return name.split("/", 1)[1]
    return name


def _split_nul(stream, chunk_size=1 << 16):
    """The NUL-separated tokens of a binary stream, read as they come."""
    pending = b""
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        pending += chunk
        *tokens, pending = pending.split(b"\0")
        yield from tokens
    if pending:
        yield pending


# ---------------------------------------------------------------------------------------------
# Backends
# ---------------------------------------------------------------------------------------------

def _git_env(extra_config=None):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_PAGER="cat", GIT_ASKPASS="",
               SSH_ASKPASS="", GIT_OPTIONAL_LOCKS="0")
    for key in [k for k in env if k.startswith("GIT_CONFIG_KEY_") or k.startswith("GIT_CONFIG_VALUE_")]:
        del env[key]
    items = list((extra_config or {}).items())
    env["GIT_CONFIG_COUNT"] = str(len(items))
    for i, (key, value) in enumerate(items):
        env[f"GIT_CONFIG_KEY_{i}"] = key
        env[f"GIT_CONFIG_VALUE_{i}"] = value
    return env


def git_version():
    """(major, minor) of the installed git, or None when git is not installed."""
    if not shutil.which("git"):
        return None
    try:
        out = subprocess.run(["git", "--version"], capture_output=True, text=True, timeout=30).stdout
    except Exception:
        return None
    m = re.search(r"(\d+)\.(\d+)", out)
    return (int(m.group(1)), int(m.group(2))) if m else None


class CliRepo:
    """A repository read through the git program."""

    backend = "git"

    def __init__(self, path):
        self.path = path
        self._cat_file = None
        self._run("rev-parse", "--git-dir")  # fails now, not halfway, when path is no repository

    def _run(self, *args):
        cmd = ["git", "-c", "core.fsmonitor=false", "-C", self.path, *args]
        result = subprocess.run(cmd, capture_output=True, env=_git_env())
        if result.returncode != 0:
            raise GitError(result.stderr.decode("utf-8", "replace").strip())
        return result.stdout

    def branches(self):
        out = self._run("for-each-ref", "--format=%(objectname)%00%(objecttype)%00%(refname)%00%(symref)",
                        "refs/heads", "refs/remotes")
        result = []
        for line in out.decode("utf-8", "surrogateescape").splitlines():
            commit, obj_type, ref, symref = line.split("\0")
            if not symref and obj_type == "commit":
                result.append((ref, commit))
        return result

    def head_ref(self):
        try:
            return self._run("symbolic-ref", "-q", "HEAD").decode().strip() or None
        except GitError:
            return None  # detached HEAD

    def tree_files(self, commit):
        out = self._run("ls-tree", "-r", "-z", "--long", "--full-tree", commit)
        for entry in out.split(b"\0"):
            if not entry:
                continue
            meta, path = entry.split(b"\t", 1)
            mode, obj_type, blob_id, size = meta.split()
            if obj_type != b"blob":
                continue
            yield (path.decode("utf-8", "surrogateescape"), int(mode, 8), blob_id.decode(),
                   int(size) if size != b"-" else None)

    def read_blob(self, blob_id, max_size=None):
        """The blob's content; None when it is missing or bigger than max_size (not read)."""
        if self._cat_file is None:
            self._cat_file = subprocess.Popen(
                ["git", "-c", "core.fsmonitor=false", "-C", self.path, "cat-file", "--batch"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_git_env())
        proc = self._cat_file
        proc.stdin.write(blob_id.encode() + b"\n")
        proc.stdin.flush()
        header = proc.stdout.readline().split()
        if len(header) != 3:  # "<id> missing"
            return None
        size = int(header[2])
        if max_size is not None and size > max_size:
            remaining = size + 1  # the content and its newline, discarded without holding it
            while remaining > 0:
                chunk = proc.stdout.read(min(remaining, 1 << 20))
                if not chunk:
                    break
                remaining -= len(chunk)
            return None
        data = proc.stdout.read(size)
        proc.stdout.read(1)  # the newline after the content
        return data

    def history_changes(self, commits):
        """(commit, path, mode, blob_id) for every file version each commit reachable from commits
        adds or changes, parents before children, so a blob first shows up where it was added.
        Merges are compared with each parent; the root commit adds all its files."""
        if not commits:
            return
        rev_list = subprocess.Popen(
            ["git", "-c", "core.fsmonitor=false", "-C", self.path, "rev-list", "--reverse",
             "--topo-order", *commits, "--"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_git_env())
        diff_tree = subprocess.Popen(
            ["git", "-c", "core.fsmonitor=false", "-C", self.path, "diff-tree", "--stdin", "-r",
             "--root", "-m", "--no-renames", "-z"],
            stdin=rev_list.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=_git_env())
        rev_list.stdout.close()  # diff-tree owns the pipe now
        try:
            commit, meta = None, None
            for token in _split_nul(diff_tree.stdout):
                if meta is not None:  # the path after a ":<modes> <ids> <status>" record
                    parts = meta.split()
                    if parts[4][:1] in (b"A", b"M", b"T", b"C"):
                        yield (commit, token.decode("utf-8", "surrogateescape"), int(parts[1], 8),
                               parts[3].decode())
                    meta = None
                elif token.startswith(b":"):
                    meta = token[1:]
                elif token:
                    commit = token.strip().decode()
        finally:
            diff_tree.stdout.close()
            for proc in (diff_tree, rev_list):
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def branches_containing(self, commit):
        out = self._run("for-each-ref", "--contains", commit, "--format=%(refname)%00%(symref)",
                        "refs/heads", "refs/remotes")
        refs = []
        for line in out.decode("utf-8", "surrogateescape").splitlines():
            ref, symref = line.split("\0")
            if not symref:
                refs.append(ref)
        return refs

    def close(self):
        if self._cat_file is not None:
            try:
                self._cat_file.stdin.close()
                self._cat_file.wait(timeout=10)
            except Exception:
                self._cat_file.kill()
            self._cat_file = None


class DulwichRepo:
    """A repository read through dulwich, for machines without git."""

    backend = "dulwich"

    def __init__(self, path):
        from dulwich.repo import Repo
        self.path = path
        try:
            self._repo = Repo(path)
        except Exception as e:
            raise GitError(str(e)) from e

    def branches(self):
        refs = self._repo.refs
        result = []
        for ref in refs.allkeys():
            if not (ref.startswith(b"refs/heads/") or ref.startswith(b"refs/remotes/")):
                continue
            if refs.read_ref(ref).startswith(b"ref: "):  # symbolic, like origin/HEAD
                continue
            try:
                commit = refs[ref]
                if self._repo[commit].type_name != b"commit":
                    continue
            except KeyError:
                continue
            result.append((ref.decode("utf-8", "surrogateescape"), commit.decode()))
        return result

    def head_ref(self):
        target = self._repo.refs.read_ref(b"HEAD") or b""
        return target[len(b"ref: "):].decode() if target.startswith(b"ref: ") else None

    def tree_files(self, commit):
        store = self._repo.object_store
        tree = self._repo[commit.encode()].tree
        for entry in store.iter_tree_contents(tree):
            yield entry.path.decode("utf-8", "surrogateescape"), entry.mode, entry.sha.decode(), None

    def read_blob(self, blob_id, max_size=None):
        try:
            data = self._repo.object_store[blob_id.encode()].as_raw_string()
        except KeyError:
            return None
        return None if max_size is not None and len(data) > max_size else data

    def history_changes(self, commits):
        from dulwich.diff_tree import CHANGE_ADD, CHANGE_COPY, CHANGE_MODIFY, tree_changes
        from dulwich.walk import ORDER_TOPO
        if not commits:
            return
        store = self._repo.object_store
        walker = self._repo.get_walker(include=[c.encode() for c in commits], order=ORDER_TOPO,
                                       reverse=True)
        for entry in walker:
            commit = entry.commit
            parent_trees = []
            for parent in commit.parents or [None]:
                try:
                    parent_trees.append(self._repo[parent].tree if parent else None)
                except KeyError:  # the parent is cut off in a shallow repo: a root commit
                    parent_trees.append(None)
            for parent_tree in parent_trees:
                for change in tree_changes(store, parent_tree, commit.tree):
                    if change.type in (CHANGE_ADD, CHANGE_MODIFY, CHANGE_COPY) and change.new.sha:
                        yield (commit.id.decode(), change.new.path.decode("utf-8", "surrogateescape"),
                               change.new.mode, change.new.sha.decode())

    def branches_containing(self, commit):
        if not hasattr(self, "_reachable"):
            self._reachable = {}
        refs = []
        for ref, tip in self.branches():
            if ref not in self._reachable:
                walker = self._repo.get_walker(include=[tip.encode()])
                self._reachable[ref] = {entry.commit.id.decode() for entry in walker}
            if commit in self._reachable[ref]:
                refs.append(ref)
        return refs

    def close(self):
        self._repo.close()


def default_backend():
    forced = os.environ.get(BACKEND_ENV, "").lower()
    if forced in ("git", "dulwich"):
        return forced
    return "git" if git_version() else "dulwich"


def open_repo(path, backend=None):
    """The repository at path (worktree, bare repo, or worktree/submodule with a .git file).
    Falls back to dulwich when git cannot read it, as git refuses repos owned by another user."""
    backend = backend or default_backend()
    if backend == "git":
        try:
            return CliRepo(path)
        except (GitError, OSError):
            pass
    return DulwichRepo(path)


# ---------------------------------------------------------------------------------------------
# Finding repositories
# ---------------------------------------------------------------------------------------------

def is_bare_repo_dir(path):
    return (os.path.isfile(os.path.join(path, "HEAD")) and os.path.isdir(os.path.join(path, "objects"))
            and os.path.isdir(os.path.join(path, "refs")) and os.path.basename(path) != ".git")


def is_repo_dir(path):
    """path is a worktree root (holds a .git folder or file) or a bare repository."""
    return os.path.exists(os.path.join(path, ".git")) or is_bare_repo_dir(path)


def find_repo_root(path):
    """The repository holding path (path itself or one of its parents), or None."""
    current = os.path.abspath(path if os.path.isdir(path) else os.path.dirname(path))
    while True:
        if is_repo_dir(current):
            return current
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def git_blob_id(data, hex_length=40):
    """The id git gives data as a blob (SHA-1, or SHA-256 in repos using it)."""
    digest = hashlib.sha256 if hex_length == 64 else hashlib.sha1
    return digest(b"blob %d\0" % len(data) + data).hexdigest()


# ---------------------------------------------------------------------------------------------
# Walking branches
# ---------------------------------------------------------------------------------------------

def select_branches(repo, branch_filter=None, strip_remote=False):
    """The repo's branches, default branch first, one per name. branch_filter: names to keep;
    "default" stands for the branch HEAD points to."""
    head = repo.head_ref()
    by_name = {}
    ordered = sorted(repo.branches(), key=lambda b: (b[0] != head, b[0].startswith("refs/remotes/"), b[0]))
    for ref, commit in ordered:
        name = _branch_name(ref, strip_remote)
        if name in ("HEAD",) or name in by_name:
            continue
        by_name[name] = Branch(name, ref, commit)
    branches = list(by_name.values())
    if branch_filter:
        wanted = {b.strip() for b in branch_filter if b and b.strip()}
        if "default" in wanted and head:
            wanted.add(_branch_name(head, strip_remote))
        branches = [b for b in branches if b.name in wanted]
    return branches


def iter_branch_files(repo, branches=None, excluded=None, prefix="", skip=None, max_size=MAX_BLOB_SIZE,
                      strip_remote=False, log=None, seen=None):
    """Every distinct (path, content) across the branches, once, as GitFile.

    branches: the Branch list to walk (default: all of select_branches). excluded(path) -> True
    drops a path; prefix keeps only paths under it; skip(path, blob_id) -> True drops content
    already scanned elsewhere (as an unchanged working-tree file); blobs over max_size are skipped.
    seen, a set, receives the id of every blob scanned or skipped as already scanned, so
    iter_history_files can leave them out.
    """
    if branches is None:
        branches = select_branches(repo, strip_remote=strip_remote)
    prefix = prefix.strip("/")
    groups = {}
    for branch in branches:
        try:
            entries = list(repo.tree_files(branch.commit))
        except Exception as e:
            if log:
                log(f"Unable to list files of branch {branch.name}: {e}")
            continue
        for path, mode, blob_id, size in entries:
            if mode not in FILE_MODES:
                continue
            if prefix and path != prefix and not path.startswith(prefix + "/"):
                continue
            if excluded and excluded(path):
                continue
            if size is not None and size > max_size:
                continue
            names = groups.setdefault((path, blob_id), [])
            if branch.name not in names:
                names.append(branch.name)
    commits = {branch.name: branch.commit for branch in branches}
    for (path, blob_id), names in groups.items():
        if seen is not None:
            seen.add(blob_id)
        if skip and skip(path, blob_id):
            continue
        data = repo.read_blob(blob_id, max_size)
        if data is None:
            continue
        yield GitFile(path, blob_id, names, data, commits.get(names[0], ""))


def iter_history_files(repo, branches, excluded=None, prefix="", seen=None, max_size=MAX_BLOB_SIZE,
                       log=None):
    """Every file version in the history of the branches that is not in seen (the blobs
    iter_branch_files already covered), once, as a GitFile with history=True at the commit that
    introduced it (path: where it was added). branches is empty: see branch_names_containing."""
    seen = set() if seen is None else seen
    prefix = prefix.strip("/")
    try:
        for commit, path, mode, blob_id in repo.history_changes([b.commit for b in branches]):
            if mode not in FILE_MODES or blob_id in seen:
                continue
            if prefix and path != prefix and not path.startswith(prefix + "/"):
                continue
            if excluded and excluded(path):
                continue
            seen.add(blob_id)
            data = repo.read_blob(blob_id, max_size)
            if data is None:
                continue
            yield GitFile(path, blob_id, [], data, commit, history=True)
    except GitError as e:
        if log:
            log(f"Unable to read the history: {e}")


def branch_names_containing(repo, commit, strip_remote=False):
    """Names of the branches whose history holds commit, default branch first (as select_branches
    orders them)."""
    containing = {_branch_name(ref, strip_remote) for ref in repo.branches_containing(commit)}
    return [b.name for b in select_branches(repo, strip_remote=strip_remote) if b.name in containing]


# ---------------------------------------------------------------------------------------------
# Cloning
# ---------------------------------------------------------------------------------------------

def _remove_tree(path):
    def make_writable(func, p, _):
        os.chmod(p, stat.S_IWRITE)  # pack files are read-only on Windows
        func(p)
    shutil.rmtree(path, onerror=make_writable)


def _scrub(text, token):
    return text.replace(token, "***") if token else text


def clone(url, dest, username=None, token=None, depth=1, insecure=False, backend=None):
    """Bare clone of url into dest with every branch; depth=None clones the whole history."""
    backend = backend or default_backend()
    version = git_version() if backend == "git" else None
    if backend == "git" and version and (not token or version >= MIN_GIT_FOR_CLONE):
        config = {}
        if token:
            basic = base64.b64encode(f"{username or 'git'}:{token}".encode()).decode()
            config["http.extraHeader"] = f"Authorization: Basic {basic}"
        if insecure:
            config["http.sslVerify"] = "false"
        cmd = ["git", "clone", "--bare", "--quiet", "--no-tags"]
        if depth:
            cmd += ["--depth", str(depth), "--no-single-branch"]
        result = subprocess.run(cmd + ["--", url, dest], capture_output=True, env=_git_env(config))
        if result.returncode != 0:
            raise GitError(_scrub(result.stderr.decode("utf-8", "replace").strip(), token))
        return
    from dulwich import porcelain
    from dulwich.config import ConfigDict
    config = ConfigDict()
    if insecure:
        config.set((b"http",), b"sslVerify", False)
    try:
        porcelain.clone(url, dest, bare=True, depth=depth, username=username if token else None,
                        password=token or None, config=config, errstream=io.BytesIO(),
                        outstream=io.BytesIO()).close()
    except Exception as e:
        raise GitError(_scrub(str(e), token)) from e


@contextlib.contextmanager
def cloned_repo(url, username=None, token=None, depth=1, insecure=False, backend=None):
    """An open repo for a bare clone of url in a temporary folder, removed on exit."""
    tmp = tempfile.mkdtemp(prefix="n0s1-clone-")
    repo = None
    try:
        dest = os.path.join(tmp, "repo.git")
        clone(url, dest, username=username, token=token, depth=depth, insecure=insecure, backend=backend)
        repo = open_repo(dest, backend=backend)
        yield repo
    finally:
        if repo is not None:
            repo.close()
        _remove_tree(tmp)
