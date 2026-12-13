"""Writing files in a folder whose content may come from someone else.

The scanned repository is often the current folder, and git can store symbolic links: a plain
open(path, "w") would overwrite whatever a link named like our report points at.
"""
import os
import stat
import tempfile

# What a plain open() gives a new file (mkstemp makes it private). Read once, here: reading the
# umask changes it for a moment, for every thread.
_umask = os.umask(0o077)
os.umask(_umask)
_NEW_FILE_MODE = 0o666 & ~_umask


def _mode(path):
    """The file mode of path itself, not of a link's target; None if there is no such file."""
    try:
        return os.lstat(path).st_mode
    except OSError:
        return None


def _open_no_follow(path, flags):
    # O_NOFOLLOW doesn't exist on Windows, where only the islink() check applies.
    if os.path.islink(path):
        raise OSError(f"[{path}] is a symbolic link, not writing to it")
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o666)


def write_text(path, text):
    """Replace the file at path with text. A link at path is replaced; its target is not touched."""
    path = os.fspath(path)
    mode = _mode(path)
    special = mode is not None and not (stat.S_ISREG(mode) or stat.S_ISLNK(mode) or stat.S_ISDIR(mode))
    if special or os.path.abspath(path).startswith("/dev/"):   # e.g. --report-file /dev/stdout, or a pipe
        with open(path, "w") as f:
            f.write(text)
        return

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".n0s1_", suffix=".tmp", dir=os.path.dirname(path) or ".")
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp_path, stat.S_IMODE(mode) if mode is not None and stat.S_ISREG(mode) else _NEW_FILE_MODE)
        os.replace(tmp_path, path)
        return
    except OSError:
        if tmp_path and os.path.exists(tmp_path):
            os.remove(tmp_path)
        if mode is None or not stat.S_ISREG(mode):
            raise
    # An existing file that can be written but not replaced: the folder is read-only, or the file
    # is a Docker bind mount.
    with os.fdopen(_open_no_follow(path, os.O_WRONLY | os.O_TRUNC), "w") as f:
        f.write(text)


def append_text(path, text, header=""):
    """Add text to the file at path, with header first if it is new. Refuses a link."""
    with os.fdopen(_open_no_follow(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND), "a") as f:
        f.write((header if os.fstat(f.fileno()).st_size == 0 else "") + text)
