import sys

import pytest

from host_hygiene import proof


@pytest.mark.skipif(sys.platform == "win32", reason="posix path forms")
def test_given_processes_around_a_directory_when_matched_then_only_those_inside_hold_it(tmp_path):
    root = tmp_path / "scratch"
    root.mkdir()
    real = str(root.resolve())
    held = {1: [real], 2: ["/usr/lib/x.so", f"{real}/deep/file"]}
    elsewhere = {3: [f"{real}-sibling/file"], 4: [str(root.resolve().parent)], 5: [""], 6: []}
    views = tuple(proof._ProcessView(pid, paths) for pid, paths in (held | elsewhere).items())

    found = proof.ResidencySnapshot(views, ()).residents(root)

    assert found.state == "resident"
    assert found.pids == tuple(held)
