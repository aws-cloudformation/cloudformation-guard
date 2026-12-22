"""
This module tests that the main method accepts
cfn-guard args and returns the expected error code
"""

from __future__ import annotations

import os.path
import subprocess
from pathlib import Path

import pytest

from pre_commit_hooks import cfn_guard
from pre_commit_hooks.cfn_guard import main


def get_guard_resource_path(relative_path):
    return os.path.join(os.path.abspath(__file__ + "/../../")) + "/guard/resources" + relative_path


def test_validate_failing_template():
    """Test a failing validate case."""
    data_dir = get_guard_resource_path("/validate/data-dir/")
    rules_dir = get_guard_resource_path("/validate/rules-dir/")
    ret = main(
        [
            data_dir,
            "--operation=validate",
            f"--rules={rules_dir}",
        ]
    )
    assert ret == 19


def test_validate_passing_template():
    """Test a success validate case."""
    first_rule = get_guard_resource_path(
        "/validate/rules-dir/s3_bucket_public_read_prohibited.guard"
    )
    second_rule = get_guard_resource_path(
        "/validate/rules-dir/s3_bucket_server_side_encryption_enabled.guard"
    )
    data = get_guard_resource_path(
        "/validate/data-dir/s3-public-read-prohibited-template-compliant.yaml"
    )
    ret = main([data, "--operation=validate", f"--rules={first_rule}", f"--rules={second_rule}"])
    assert ret == 0


def test_passing_tests():
    """Test a success test case."""
    directory = get_guard_resource_path(
        "/validate/rules-dir/s3_bucket_public_read_prohibited.guard"
    )
    ret = main(
        [
            directory,
            "--operation=test",
            f"--dir={directory}",
        ]
    )
    assert ret == 0


def test_failing_tests():
    """Test a failing test case."""
    directory = os.path.join(os.path.abspath(__file__ + "/../")) + "/resources"
    ret = main(
        [
            directory,
            "--operation=test",
            f"--dir={directory}",
        ]
    )
    assert ret == 7


@pytest.fixture(name="guard_commands")
def fixture_guard_commands(monkeypatch, tmp_path):
    """Record the arguments cfn-guard is called with instead of running it."""
    commands = []

    def run(command, **_kwargs):
        commands.append(command[1:])
        return subprocess.CompletedProcess(command, 0)

    (tmp_path / cfn_guard.get_binary_name()).touch()
    monkeypatch.setattr(cfn_guard, "install_dir", str(tmp_path))
    monkeypatch.setattr(subprocess, "run", run)
    return commands


def test_binary_is_installed_per_version():
    """Test that another version of the hook does not reuse the installed binary."""
    assert Path(cfn_guard.install_dir).name == cfn_guard.GUARD_BINARY_VERSION


def test_validate_paths_with_spaces(guard_commands):
    """Test that a path with spaces is passed as a single argument."""
    ret = main(["data/my template.yaml", "--operation=validate", "--rules=my rules"])
    assert ret == 0
    assert guard_commands == [["validate", "--rules=my rules", "--data=data/my template.yaml"]]


def test_tests_run_once(guard_commands):
    """Test that the tests are not repeated for every changed file."""
    ret = main(["a.guard", "b.guard", "c.guard", "--operation=test", "--dir=resources"])
    assert ret == 0
    assert guard_commands == [["test", "--dir=resources"]]


@pytest.mark.parametrize(("operation", "missing"), [("validate", "--rules"), ("test", "--dir")])
def test_missing_argument(guard_commands, capsys, operation, missing):
    """Test that the argument an operation needs is reported when it is missing."""
    with pytest.raises(SystemExit) as error:
        main(["a.yaml", f"--operation={operation}"])
    assert error.value.code == 2
    assert f"{missing} is required" in capsys.readouterr().err
    assert guard_commands == []
