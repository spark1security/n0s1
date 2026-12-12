"""Scan a remote repository from a local clone instead of through the platform API.

Used by the GitHub and GitLab controllers when the user opts in (--clone): one bare, shallow clone
holds the tip of every branch, so files are read locally instead of one API request each, without
rate limits or timeouts. The clone lives in a temporary folder removed as soon as the repository
is scanned, and the token is sent in an HTTP header, never written to disk.
"""
import logging
import urllib.parse

try:
    import gitrepo
except Exception:
    import n0s1.gitrepo as gitrepo

try:
    import decoders
except Exception:
    import n0s1.decoders as decoders


def parse_branch_filter(branch):
    """--branch "main,dev" -> ["main", "dev"]; None or "" -> None (every branch)."""
    if not branch:
        return None
    names = [b.strip() for b in str(branch).split(",") if b.strip()]
    return names or None


def iter_cloned_files(controller, clone_url, username, token, url_for, branch=None, insecure=False,
                      history=False):
    """Clone clone_url and yield controller.pack_data(text, url) for every distinct file of its
    branches. url_for(ref, path) builds the file's web URL for a branch name or a commit SHA.

    The ticket's url is the permalink at the commit scanned (the report adds #L<line>), so the
    link opens the exact content that leaked even after the branch moves on. Its finding_id_url
    is the branch URL, so a finding keeps its ID across scans while the file is unchanged, and
    matches the ID the API mode gives it. Errors are logged, not raised, so one repository
    failing to clone does not stop the scan of the others.

    history: clone the whole history, not only the latest commits, and also yield every older
    file version of the branches, at the commit that introduced it (its permalink is stable, so
    it is the finding's ID URL too)."""
    what = "whole history" if history else "latest commit of each branch"
    controller.log_message(f"Cloning {clone_url} (bare, {what}) into a temporary folder; it is deleted "
                           f"after the scan.", logging.INFO)
    try:
        with gitrepo.cloned_repo(clone_url, username=username, token=token,
                                 depth=None if history else 1, insecure=insecure) as repo:
            branches = gitrepo.select_branches(repo, branch_filter=parse_branch_filter(branch),
                                               strip_remote=True)
            controller.log_message(f"Scanning [{len(branches)}] branch(es) from the clone "
                                   f"(read with {repo.backend}): {', '.join(b.name for b in branches)}",
                                   logging.INFO)
            total = 0
            seen = set()
            for git_file in gitrepo.iter_branch_files(
                    repo, branches=branches, seen=seen,
                    log=lambda m: controller.log_message(m, logging.WARNING)):
                text = decoders.file_bytes_to_text(git_file.data)
                if not text:
                    continue
                total += 1
                branch_url = url_for(git_file.branches[0], git_file.path)
                # Percent-encoded so a path with spaces or '#' still opens; the ID keeps the raw
                # path, as the API mode does.
                url = (url_for(git_file.commit, urllib.parse.quote(git_file.path, safe="/"))
                       if git_file.commit else branch_url)
                ticket = controller.pack_data(text, url)
                ticket["finding_id_url"] = branch_url
                ticket["git"] = {"path": git_file.path, "branches": git_file.branches,
                                 "commit": git_file.commit, "blob": git_file.blob_id}
                yield ticket
            if history:
                controller.log_message(f"Scanning the history of {clone_url}", logging.INFO)
                for git_file in gitrepo.iter_history_files(
                        repo, branches, seen=seen,
                        log=lambda m: controller.log_message(m, logging.WARNING)):
                    text = decoders.file_bytes_to_text(git_file.data)
                    if not text:
                        continue
                    total += 1
                    url = url_for(git_file.commit, urllib.parse.quote(git_file.path, safe="/"))
                    ticket = controller.pack_data(text, url)
                    ticket["finding_id_url"] = url_for(git_file.commit, git_file.path)
                    ticket["git"] = {"path": git_file.path, "commit": git_file.commit,
                                     "blob": git_file.blob_id, "history": True}
                    ticket["git_branches_lookup"] = (
                        lambda c=git_file.commit: gitrepo.branch_names_containing(repo, c, strip_remote=True))
                    yield ticket
            controller.log_message(f"Scanned [{total}] distinct file version(s) from {clone_url}",
                                   logging.INFO)
    except gitrepo.GitError as e:
        controller.log_message(f"Unable to clone {clone_url}: {e}", logging.ERROR)
