"""The running commit is compared with the release tag named by the VERSION file.

Release tags are annotated, so the tag has to be peeled to its commit before
comparing: sitting exactly on v0.3.0 used to be reported as "ahead of v0.3.0".
"""
import subprocess

import pytest

from app import _read_git_version


def _git(repo, *args):
    subprocess.run(  # noqa: S603
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",  # noqa: S607
         "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True, timeout=30,
    )


def _commit(repo, name):
    (repo / name).write_text(name, encoding="utf-8")
    _git(repo, "add", name)
    _git(repo, "commit", "-m", f"add {name}")


@pytest.fixture()
def repo(tmp_path):
    _git(tmp_path, "init", "--initial-branch=main")
    _commit(tmp_path, "one.txt")
    return tmp_path


class TestReadGitVersion:
    def test_annotated_release_tag_on_head_is_a_match(self, repo):
        _git(repo, "tag", "-a", "v1.2.3", "-m", "release")
        commit, branch, matches = _read_git_version(str(repo), "1.2.3")
        assert matches is True
        assert branch == "main"
        assert len(commit) >= 7

    def test_lightweight_release_tag_on_head_is_a_match(self, repo):
        _git(repo, "tag", "v1.2.3")
        assert _read_git_version(str(repo), "1.2.3")[2] is True

    def test_commit_after_the_release_tag_is_ahead(self, repo):
        _git(repo, "tag", "-a", "v1.2.3", "-m", "release")
        _commit(repo, "two.txt")
        commit, branch, matches = _read_git_version(str(repo), "1.2.3")
        assert matches is False
        assert commit and branch == "main"

    def test_missing_tag_is_not_a_match(self, repo):
        commit, _branch, matches = _read_git_version(str(repo), "9.9.9")
        assert matches is False
        assert commit

    def test_unknown_version_is_not_a_match(self, repo):
        _git(repo, "tag", "-a", "vunknown", "-m", "not a release")
        assert _read_git_version(str(repo), "unknown")[2] is False

    def test_directory_that_is_not_a_repository(self, tmp_path, monkeypatch):
        # Keep git from walking up into whatever repository holds the temp dir.
        monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
        assert _read_git_version(str(tmp_path), "1.2.3") == ("", "", False)
