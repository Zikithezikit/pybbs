#!/usr/bin/env python3
"""Check the parts of CODING_STANDARD.md that compilers and linters do not.

The C++ checks work on text with comments and literals blanked out. They rely
on the layout clang-format enforces, so run clang-format first. The Python
checks use the ast module.

Exit status is 0 when every rule holds and 1 otherwise. The assertion density
of each layer is always printed.
"""

from __future__ import annotations

import ast
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

MAX_FUNCTION_LINES = 60
MIN_ASSERTION_DENSITY = 2.0
# Rule 5 sets the minimum for the core and the Python package. The binding's
# density is reported for information.
DENSITY_ENFORCED_LAYERS = frozenset({"core", "python"})

CORE_DIR = "src/core"
BINDING_DIR = "src/bindings"
FUZZ_DIR = "fuzz"
PYTHON_DIRS = ("src/pybbs", "scripts", "tools")
PYTHON_PACKAGE_DIR = "src/pybbs"

# Files that may use conditional compilation, with the reason. Everything
# else is limited to #include and #pragma once.
CONDITIONAL_COMPILATION_ALLOWED = {
    "src/bindings/os_random.cpp": "each operating system has its own random source",
    "src/core/secure.cpp": "the non-elidable wipe is a platform primitive",
}

# Rules for all C++ we write.
CPP_FORBIDDEN_EVERYWHERE = {
    r"\bgoto\b": "goto (rule 1)",
    r"\b(?:setjmp|longjmp)\b": "setjmp/longjmp (rule 1)",
    r"\bassert\s*\(": "assert() disappears under NDEBUG (rule 5)",
    r"#\s*include\s*<(?:cassert|assert\.h)>": "<cassert> (rule 5)",
    r"\bvirtual\b": "virtual function (rule 9)",
    r"\(\s*\*\s*\w+\s*\)\s*\(": "function pointer (rule 9)",
    r"->\s*\*|\.\s*\*": "pointer to member (rule 9)",
    r"#\s*define\b": "macro definition (rule 8)",
    r"##": "token pasting (rule 8)",
    r"\b__VA_ARGS__\b": "variadic macro (rule 8)",
}

# Extra rules for the core, which neither throws, loops without a bound nor
# allocates.
CPP_FORBIDDEN_IN_CORE = {
    r"\bwhile\b": "while loop (rule 2)",
    r"\bdo\b": "do loop (rule 2)",
    r"\b(?:throw|try|catch)\b": "exception (rule 1)",
    r"\bnew\b": "new (rule 3)",
    r"\bdelete\b(?!\s*;)": "delete (rule 3)",
    r"\b(?:malloc|calloc|realloc|free|aligned_alloc)\s*\(": "heap allocation (rule 3)",
    r"\bstd::(?:vector|string|deque|list|map|set|unordered_map|unordered_set)\b": (
        "allocating container (rule 3)"
    ),
    r"\bstd::(?:make_unique|make_shared|unique_ptr|shared_ptr|function)\b": (
        "owning or type-erased wrapper (rules 3 and 9)"
    ),
    r"#\s*include\s*<(?:vector|string|memory|functional|iostream|map|set)>": (
        "header of an allocating facility (rule 3)"
    ),
}

CPP_ASSERTION_PATTERNS = (
    r"return\s+(?:core::)?Status::(?!ok\b)\w+",
    r"!\s*(?:core::)?is_ok\s*\(",
    r"\braise_for_status\s*\(",
    r"\bthrow\b",
)

CPP_CONTAINER_KEYWORDS = ("namespace", "struct", "class", "union", "enum", "extern")
CPP_FUNCTION_HEADER = re.compile(
    r"\)\s*(?:const\s*)?(?:noexcept(?:\s*\([^)]*\))?\s*)?(?:->\s*[\w:<>,&*\s]+)?\s*$"
)
PREPROCESSOR_LINE = re.compile(r"^\s*#\s*(\w+)(.*)$")
# The same, for removing directives from a whole file while keeping its lines.
PREPROCESSOR_LINE_ANYWHERE = re.compile(r"^[ \t]*#[^\n]*", re.MULTILINE)
PYTHON_CHECK_PREFIXES = ("check_", "_check_", "require_", "_require_")


@dataclass
class Function:
    """One function definition and what the density report needs from it."""

    name: str
    first_line: int
    last_line: int
    assertions: int

    @property
    def length(self) -> int:
        """Number of lines from the start of the header to the closing brace."""
        return self.last_line - self.first_line + 1


@dataclass
class Report:
    """Collects violations and the functions found in each layer."""

    violations: list[str] = field(default_factory=list)
    functions: dict[str, list[Function]] = field(default_factory=dict)

    def fail(self, path: Path, line: int, message: str) -> None:
        """Record one violation."""
        shown = path.relative_to(ROOT) if path.is_relative_to(ROOT) else path
        self.violations.append(f"{shown.as_posix()}:{line}: {message}")

    def add_functions(self, layer: str, functions: list[Function]) -> None:
        """Add the functions of one file to a layer."""
        self.functions.setdefault(layer, []).extend(functions)


def blank_comments_and_literals(source: str) -> str:
    """Replace comments, strings and character literals with spaces.

    Newlines are kept, so line numbers in the result match the input.
    """
    pattern = re.compile(
        r"//[^\n]*"
        r"|/\*.*?\*/"
        r'|R"(?P<delim>[^()\\\s]{0,16})\(.*?\)(?P=delim)"'
        r'|"(?:\\.|[^"\\\n])*"'
        r"|'(?:\\.|[^'\\\n])+'",
        re.DOTALL,
    )

    def blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    return pattern.sub(blank, source)


def line_of(text: str, offset: int) -> int:
    """Return the 1-based line number of a character offset."""
    return text.count("\n", 0, offset) + 1


def cpp_block_kind(header: str) -> str:
    """Classify the block that a '{' opens from the text in front of it."""
    stripped = header.strip()
    words = stripped.replace("inline ", "").replace("constexpr ", "").split()
    if words and words[0] in CPP_CONTAINER_KEYWORDS:
        return "container"
    if stripped.startswith("NB_MODULE") or CPP_FUNCTION_HEADER.search(stripped):
        return "function"
    return "other"


def cpp_function_name(header: str) -> str:
    """Extract a readable name from a function header."""
    before_arguments = header.split("(", maxsplit=1)[0]
    names = re.findall(r"[\w:~]+", before_arguments)
    return names[-1] if names else "<unknown>"


def count_cpp_assertions(body: str) -> int:
    """Count the always-on checks in a function body."""
    return sum(len(re.findall(pattern, body)) for pattern in CPP_ASSERTION_PATTERNS)


def find_cpp_functions(text: str) -> list[Function]:
    """Find function definitions in blanked C++ text.

    A function is a brace block whose enclosing blocks are all namespaces or
    type definitions. Lambdas and local blocks belong to the function around
    them.
    """
    functions: list[Function] = []
    stack: list[tuple[str, int, int]] = []  # kind, header start, open brace
    header_start = 0
    for match in re.finditer(r"[{};]", text):
        offset = match.start()
        brace = match.group(0)
        inside_function = any(kind != "container" for kind, _, _ in stack)
        if brace == "{":
            kind = "other" if inside_function else cpp_block_kind(text[header_start:offset])
            stack.append((kind, header_start, offset))
        elif brace == "}" and stack:
            kind, start, opened = stack.pop()
            if kind == "function":
                header = text[start:opened]
                first = line_of(text, start + len(header) - len(header.lstrip()))
                body = text[opened:offset]
                functions.append(
                    Function(
                        cpp_function_name(header),
                        first,
                        line_of(text, offset),
                        count_cpp_assertions(body),
                    )
                )
        if not any(kind != "container" for kind, _, _ in stack):
            header_start = offset + 1
    return functions


def check_cpp_patterns(path: Path, text: str, rules: dict[str, str], report: Report) -> None:
    """Report every match of a forbidden pattern."""
    for pattern, message in rules.items():
        for match in re.finditer(pattern, text):
            report.fail(path, line_of(text, match.start()), message)


def check_cpp_preprocessor(path: Path, text: str, report: Report) -> None:
    """Allow #include and #pragma once, and #if only in the listed files."""
    relative = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else ""
    conditional_ok = relative in CONDITIONAL_COMPILATION_ALLOWED
    for number, line in enumerate(text.splitlines(), start=1):
        match = PREPROCESSOR_LINE.match(line)
        if match is None:
            continue
        directive, rest = match.group(1), match.group(2).strip()
        if directive == "include" or (directive == "pragma" and rest == "once"):
            continue
        if conditional_ok and directive in {"if", "ifdef", "ifndef", "elif", "else", "endif"}:
            continue
        if conditional_ok and directive == "error":
            continue
        report.fail(path, number, f"preprocessor directive #{directive} (rule 8)")


def check_cpp_file(path: Path, layer: str, report: Report) -> None:
    """Run every C++ check on one file."""
    source = path.read_text(encoding="utf-8")
    text = blank_comments_and_literals(source)
    check_cpp_patterns(path, text, CPP_FORBIDDEN_EVERYWHERE, report)
    if layer == "core":
        check_cpp_patterns(path, text, CPP_FORBIDDEN_IN_CORE, report)
    # Include lines keep their file names only in the unblanked source.
    check_cpp_preprocessor(path, source, report)
    functions = find_cpp_functions(PREPROCESSOR_LINE_ANYWHERE.sub("", text))
    for function in functions:
        if function.length > MAX_FUNCTION_LINES:
            report.fail(
                path,
                function.first_line,
                f"{function.name} is {function.length} lines long, "
                f"the limit is {MAX_FUNCTION_LINES} (rule 4)",
            )
    if path.suffix == ".cpp":
        report.add_functions(layer, functions)


class PythonVisitor(ast.NodeVisitor):
    """Collect functions and rule violations from one Python module."""

    def __init__(self, path: Path, report: Report) -> None:
        """Remember where findings go."""
        self.path = path
        self.report = report
        self.functions: list[Function] = []
        self.calls: dict[str, set[str]] = {}
        self._current: list[str] = []

    def visit_While(self, node: ast.While) -> None:
        """Reject while loops: their bound is not visible in the code."""
        self.report.fail(self.path, node.lineno, "while loop (rule 2)")
        self.generic_visit(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        """Reject assert statements, which python -O removes."""
        self.report.fail(self.path, node.lineno, "assert statement disappears under -O (rule 5)")
        self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        """Record a function and descend into it."""
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        """Record a coroutine function and descend into it."""
        self._function(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Record which function calls which, for the recursion check."""
        name = called_name(node)
        if self._current and name is not None:
            self.calls.setdefault(self._current[-1], set()).add(name)
        self.generic_visit(node)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        last_line = node.end_lineno if node.end_lineno is not None else node.lineno
        function = Function(node.name, node.lineno, last_line, count_python_assertions(node))
        self.functions.append(function)
        if function.length > MAX_FUNCTION_LINES:
            self.report.fail(
                self.path,
                node.lineno,
                f"{node.name} is {function.length} lines long, "
                f"the limit is {MAX_FUNCTION_LINES} (rule 4)",
            )
        self._current.append(node.name)
        self.generic_visit(node)
        self._current.pop()


def called_name(node: ast.Call) -> str | None:
    """Return the plain name a call goes to, for f() and self.f() forms."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    if (
        isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id in {"self", "cls"}
    ):
        return node.func.attr
    return None


def count_python_assertions(node: ast.AST) -> int:
    """Count raise statements and calls to validation helpers in a function."""
    count = 0
    for child in ast.walk(node):
        if isinstance(child, ast.Raise):
            count += 1
        elif isinstance(child, ast.Call):
            name = called_name(child)
            if name is None and isinstance(child.func, ast.Attribute):
                name = child.func.attr
            if name is not None and name.startswith(PYTHON_CHECK_PREFIXES):
                count += 1
    return count


def find_recursion(calls: dict[str, set[str]]) -> list[str]:
    """Return the functions that can reach themselves through calls."""
    recursive = []
    for start in sorted(calls):
        seen: set[str] = set()
        pending = list(calls[start])
        for _ in range(len(calls) * len(calls) + len(pending) + 1):
            if not pending:
                break
            name = pending.pop()
            if name == start:
                recursive.append(start)
                break
            if name not in seen:
                seen.add(name)
                pending.extend(calls.get(name, ()))
    return recursive


def check_python_file(path: Path, report: Report) -> None:
    """Run every Python check on one file."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    visitor = PythonVisitor(path, report)
    visitor.visit(tree)
    for name in find_recursion(visitor.calls):
        report.fail(path, 1, f"{name} is recursive (rule 1)")
    if PYTHON_PACKAGE_DIR in path.as_posix():
        report.add_functions("python", visitor.functions)


def density(functions: list[Function]) -> float:
    """Return the average number of assertions per function."""
    if not functions:
        return 0.0
    return sum(function.assertions for function in functions) / len(functions)


def check_density(report: Report) -> None:
    """Print the density of each layer and fail the ones below the minimum."""
    for layer in sorted(report.functions):
        functions = report.functions[layer]
        value = density(functions)
        total = sum(function.assertions for function in functions)
        print(f"{layer}: {total} assertions in {len(functions)} functions, density {value:.2f}")
        if layer in DENSITY_ENFORCED_LAYERS and functions and value < MIN_ASSERTION_DENSITY:
            report.violations.append(
                f"{layer}: assertion density {value:.2f} is below "
                f"{MIN_ASSERTION_DENSITY:.1f} (rule 5)"
            )


def cpp_files(directory: str) -> list[Path]:
    """List the C++ sources and headers below a directory."""
    base = ROOT / directory
    return sorted(path for path in base.rglob("*") if path.suffix in {".cpp", ".hpp"})


def main() -> int:
    """Check the repository and print the result."""
    report = Report()
    for path in cpp_files(CORE_DIR):
        check_cpp_file(path, "core", report)
    for path in cpp_files(BINDING_DIR):
        check_cpp_file(path, "binding", report)
    for path in cpp_files(FUZZ_DIR):
        check_cpp_file(path, "fuzz", report)
    report.functions.pop("fuzz", None)
    for directory in PYTHON_DIRS:
        for path in sorted((ROOT / directory).rglob("*.py")):
            check_python_file(path, report)
    check_density(report)
    for violation in report.violations:
        print(violation, file=sys.stderr)
    if report.violations:
        print(f"{len(report.violations)} violation(s)", file=sys.stderr)
        return 1
    print("coding standard checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
