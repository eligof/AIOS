"""Unit tests of the Sentinel gauntlet's harness (S5 §4): no VM, no root. The C helpers are
compiled with the host's `cc -static` and run here; the guest drivers run under this Python
against fake CLIs, fake systemctl scripts and fake /proc and /sys trees. Part of `make check`
(make e2e-unit, which loads the pytester plugin for the conftest tests)."""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


# --- conftest.py -------------------------------------------------------------------------


def test_every_pass_is_counted_and_each_phase_report_is_kept(pytester: pytest.Pytester, tmp_path: Path) -> None:
    # The gauntlet's fixture keeps its VM unless every test passed, and its failure dump needs
    # to know that the row just failed; the module is not incremental.
    pytester.makeconftest((HERE / "conftest.py").read_text())
    counts, reports = tmp_path / "counts.json", tmp_path / "reports.txt"
    pytester.makepyfile(
        test_counted=textwrap.dedent(
            f"""
            import json
            import pytest

            @pytest.fixture(scope="module")
            def vm(request):
                yield
                with open({str(counts)!r}, "w") as f:
                    json.dump({{"passed": getattr(request.node, "_aios_passed", 0),
                               "any_failed": getattr(request.node, "_aios_any_failed", False)}}, f)

            @pytest.fixture
            def watch(request):
                yield
                with open({str(reports)!r}, "a") as f:
                    f.write(f"{{request.node.name}} {{request.node.rep_call.failed}}\\n")

            def test_a(vm, watch):
                pass

            def test_b(vm, watch):
                assert False

            def test_c(vm, watch):
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=2, failed=1)
    assert json.loads(counts.read_text()) == {"passed": 2, "any_failed": True}
    assert reports.read_text().splitlines() == ["test_a False", "test_b True", "test_c False"]


def test_a_teardown_error_counts_against_the_module(pytester: pytest.Pytester, tmp_path: Path) -> None:
    # The gauntlet's global invariants are checked in each row's teardown: a breach must keep
    # the VM although every row's own call passed.
    pytester.makeconftest((HERE / "conftest.py").read_text())
    counts = tmp_path / "counts.json"
    pytester.makepyfile(
        test_torn=textwrap.dedent(
            f"""
            import json
            import pytest

            @pytest.fixture(scope="module")
            def vm(request):
                yield
                with open({str(counts)!r}, "w") as f:
                    json.dump({{"passed": getattr(request.node, "_aios_passed", 0),
                               "any_failed": getattr(request.node, "_aios_any_failed", False)}}, f)

            @pytest.fixture
            def invariants(request):
                yield
                if request.node.name == "test_x":
                    pytest.fail("NRestarts=1")

            def test_x(vm, invariants):
                pass

            def test_y(vm, invariants):
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=2, errors=1)
    assert json.loads(counts.read_text()) == {"passed": 2, "any_failed": True}


def test_an_incremental_module_still_xfails_after_a_failure(pytester: pytest.Pytester) -> None:
    pytester.makeconftest((HERE / "conftest.py").read_text())
    pytester.makepyfile(
        test_steps=textwrap.dedent(
            """
            import pytest

            pytestmark = pytest.mark.incremental

            def test_1():
                pass

            def test_2():
                assert False

            def test_3():
                pass
            """
        )
    )

    result = pytester.runpytest("-p", "no:cacheprovider")

    result.assert_outcomes(passed=1, failed=1, xfailed=1)
