"""Tests for tools/check_power_of_ten.py on small synthetic inputs."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from types import ModuleType

TOOL_PATH = Path(__file__).resolve().parent.parent / "tools" / "check_power_of_ten.py"


@pytest.fixture(scope="module")
def tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_power_of_ten", TOOL_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CPP_SAMPLE = """\
namespace demo {

namespace {

struct Pair {
  int first;
  int second;
};

constexpr std::array<int, 2> table{
    1,
    2,
};

[[nodiscard]] Status helper(const int value) noexcept {
  if (value < 0) {
    return Status::invalid_length;  // return Status::fake in a comment
  }
  const auto text = "while (true) { goto fail; }";
  return Status::ok;
}

}  // namespace

Status outer(const std::span<const int> values) noexcept {
  for (const int value : values) {
    if (const Status status = helper(value); !is_ok(status)) {
      return status;
    }
  }
  return Status::ok;
}

}  // namespace demo
"""


def test_cpp_functions_are_found_with_lines_and_assertions(tool: ModuleType) -> None:
    text = tool.blank_comments_and_literals(CPP_SAMPLE)
    functions = tool.find_cpp_functions(text)
    assert [function.name for function in functions] == ["helper", "outer"]
    helper, outer = functions
    assert (helper.first_line, helper.last_line) == (15, 21)
    assert helper.assertions == 1
    assert outer.assertions == 1
    assert outer.length == 8


def test_blanking_keeps_line_numbers_and_hides_literals(tool: ModuleType) -> None:
    text = tool.blank_comments_and_literals(CPP_SAMPLE)
    assert text.count("\n") == CPP_SAMPLE.count("\n")
    assert "goto" not in text
    assert "fake" not in text


@pytest.mark.parametrize(
    ("snippet", "expected"),
    [
        ("void f() { while (x) {} }", "while loop"),
        ("void f() { do { } while (x); }", "do loop"),
        ("void f() { auto p = new int; }", "new"),
        ("std::vector<int> v;", "allocating container"),
        ("void f() { throw 1; }", "exception"),
    ],
)
def test_core_rules_flag_forbidden_constructs(
    tool: ModuleType, snippet: str, expected: str
) -> None:
    report = tool.Report()
    tool.check_cpp_patterns(TOOL_PATH, snippet, tool.CPP_FORBIDDEN_IN_CORE, report)
    assert any(expected in violation for violation in report.violations)


@pytest.mark.parametrize(
    ("snippet", "expected"),
    [
        ("int (*callback)(int);", "function pointer"),
        ("struct A { virtual void f(); };", "virtual"),
        ("#define SQUARE(x) ((x) * (x))", "macro"),
        ("void f() { assert(x); }", "assert"),
        ("void f() { goto end; }", "goto"),
    ],
)
def test_general_rules_flag_forbidden_constructs(
    tool: ModuleType, snippet: str, expected: str
) -> None:
    report = tool.Report()
    tool.check_cpp_patterns(TOOL_PATH, snippet, tool.CPP_FORBIDDEN_EVERYWHERE, report)
    assert any(expected in violation for violation in report.violations)


def test_deleted_functions_are_not_a_delete_expression(tool: ModuleType) -> None:
    report = tool.Report()
    snippet = "struct A { A(const A&) = delete; };"
    tool.check_cpp_patterns(TOOL_PATH, snippet, tool.CPP_FORBIDDEN_IN_CORE, report)
    assert report.violations == []


def test_python_recursion_is_found_through_other_functions(tool: ModuleType) -> None:
    calls = {"a": {"b"}, "b": {"c"}, "c": {"a"}, "d": {"a"}}
    assert tool.find_recursion(calls) == ["a", "b", "c"]
    assert tool.find_recursion({"a": {"b"}, "b": set()}) == []


def test_python_rules(tool: ModuleType, tmp_path: Path) -> None:
    source = tmp_path / "sample.py"
    source.write_text(
        "def check_positive(value):\n"
        "    if value < 0:\n"
        "        raise ValueError\n"
        "\n"
        "def loop(value):\n"
        "    check_positive(value)\n"
        "    while value:\n"
        "        value -= 1\n"
        "    assert value == 0\n",
        encoding="utf-8",
    )
    report = tool.Report()
    visitor = tool.PythonVisitor(source, report)
    visitor.visit(tool.ast.parse(source.read_text(encoding="utf-8")))
    assert [function.assertions for function in visitor.functions] == [1, 1]
    messages = " ".join(report.violations)
    assert "while loop" in messages
    assert "assert statement" in messages
