"""Scans without an API key send usage data to n0s1: block that call in every test."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from n0s1.controllers import spark1  # noqa: E402


def _blocked(*args, **kwargs):
    raise ConnectionError("tests don't contact the n0s1 backend")


spark1.Spark1._post_request = _blocked
