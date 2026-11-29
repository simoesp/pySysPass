"""Regression tests for scripts/ci/annotate_failures.py (CI annotation emit).

The failure channel for this repo's CI is check-run annotations (job logs live
on *.blob.core.windows.net, blocked by the host's default-deny egress), so the
annotator's escaping and masking rules are load-bearing. These tests pin the
behaviors the reviewer's round-1/round-2 findings flagged:

- GitHub's workflow-command parser is /^::(\\w+)(.*?)::(.*)$/ with a NON-GREEDY
  props group, so any ':' inside an attribute value must be escaped (%3A) or it
  truncates title= and leaks the remainder into the message body.
- mask() must mask secrets after key/token/secret/password/passwd names but
  must NOT destroy diagnostics (e.g. 'password authentication failed').
- annotate_shell() must never emit more than MAX_ANNOTATIONS lines.
"""

import io
import os
import re
import sys
import xml.etree.ElementTree as ET
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "ci"))

from annotate_failures import (  # noqa: E402
    MAX_ANNOTATIONS,
    annotate_junit,
    annotate_shell,
    emit,
    mask,
)

# GitHub's reference workflow-command parser (actions/toolkit Command.ts).
# Non-greedy props group: a raw ':' inside an attribute value splits the header.
GH_COMMAND = re.compile(r"^::(\w+)(.*?)::(.*)$", re.DOTALL)


def parse_annotation(line):
    """Parse an emitted annotation with GitHub's reference parser.

    Returns (command, props, message) where props values are still escaped.
    Asserts the line parsed at all.
    """
    m = GH_COMMAND.match(line.strip())
    assert m, f"line did not parse as a workflow command: {line!r}"
    cmd, props_str, msg = m.groups()
    props = {}
    for part in props_str.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            props[k.lstrip()] = v
    return cmd, props, msg


def unescape_attr(value):
    """Reverse emit()'s attribute escaping: %3A -> ':', %25 -> '%'."""
    return value.replace("%3A", ":").replace("%25", "%")


def run_junit(testcases):
    """Write a minimal junitxml, run annotate_junit, return (count, lines)."""
    root = ET.Element("testsuite", name="pytest")
    for tc in testcases:
        elem = ET.SubElement(root, "testcase", tc["attrs"])
        kind = tc.get("kind", "failure")
        node = ET.SubElement(elem, kind)
        node.text = tc.get("text", "failed")
    buf = io.StringIO()
    with redirect_stdout(buf):
        count = annotate_junit_from_string(ET.tostring(root, xml_declaration=True, encoding="unicode"))
    return count, [ln for ln in buf.getvalue().splitlines() if ln.strip()]


def annotate_junit_from_string(xml_text):
    import tempfile

    with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False, encoding="utf-8") as fh:
        fh.write(xml_text)
        path = fh.name
    try:
        return annotate_junit(path)
    finally:
        os.unlink(path)


class TestTitleRoundTrip:
    """Blocker round-1: pytest nodeids contain '::' which breaks GitHub's parser."""

    NODEID = "tests/test_foo.py::tests.test_foo.TestBar::test_baz"

    def test_full_nodeid_round_trips(self):
        count, lines = run_junit([
            {"attrs": {"file": "tests/test_foo.py", "line": "10",
                       "classname": "tests.test_foo.TestBar", "name": "test_baz"},
             "text": "AssertionError: 1 != 2"},
        ])
        assert count == 1
        assert len(lines) == 1
        cmd, props, msg = parse_annotation(lines[0])
        assert cmd == "error"
        assert props["file"] == "tests/test_foo.py"
        assert props["line"] == "10"
        # The whole nodeid survives the reference parser as the title.
        assert unescape_attr(props["title"]) == self.NODEID
        # No raw ':' anywhere in the props span (else the header split early).
        props_span = lines[0].split("::", 1)[1].rsplit("::" + msg, 1)[0]
        assert ":" not in props_span
        # Message body keeps raw '::' (only attributes are escaped).
        assert "%3A" not in msg

    def test_error_tag_annotated(self):
        count, lines = run_junit([
            {"attrs": {"file": "tests/test_err.py", "line": "3",
                       "classname": "tests.test_err.TestE", "name": "test_boom"},
             "kind": "error", "text": "RuntimeError: boom"},
        ])
        assert count == 1
        cmd, props, msg = parse_annotation(lines[0])
        assert cmd == "error"
        assert unescape_attr(props["title"]) == (
            "tests/test_err.py::tests.test_err.TestE::test_boom")
        assert "boom" in msg

    def test_missing_file_derived_from_classname(self):
        count, lines = run_junit([
            {"attrs": {"classname": "tests.module.TestClass", "name": "test_method"},
             "text": "fail"},
        ])
        assert count == 1
        cmd, props, msg = parse_annotation(lines[0])
        assert props["file"] == "tests/module/TestClass.py"

    def test_percent_in_attribute_escaped_first(self):
        # '%' must become '%25' BEFORE ':' becomes '%3A', otherwise a literal
        # '%3A' in a path could forge a split after unescaping.
        count, lines = run_junit([
            {"attrs": {"file": "tests/a%3Ab.py", "line": "1",
                       "classname": "tests.t.T", "name": "x%y"},
             "text": "fail"},
        ])
        assert count == 1
        cmd, props, msg = parse_annotation(lines[0])
        # Round-trips to the original, not to a forged ':'.
        assert unescape_attr(props["file"]) == "tests/a%3Ab.py"

    def test_commas_and_newlines_not_in_attributes(self):
        count, lines = run_junit([
            {"attrs": {"file": "tests/test_c.py", "line": "1",
                       "classname": "tests.test_c.T", "name": "test_c"},
             "text": "AssertionError: a,b,\nc,d"},
        ])
        assert count == 1
        cmd, props, msg = parse_annotation(lines[0])
        # The header must split exactly once from the right; commas in the
        # message must not have polluted props.
        assert props["file"] == "tests/test_c.py"
        assert "\n" not in lines[0].replace("%0A", "")


class TestEmitEscaping:
    def test_colon_escaped_in_attributes(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            emit("error", "msg", file_path="p:q", line="1", title="t:u::v")
        cmd, props, msg = parse_annotation(buf.getvalue())
        assert props["file"] == "p%3Aq"
        assert props["title"] == "t%3Au%3A%3Av"

    def test_percent_doubled_escaped(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            emit("error", "100% done", file_path="p%q", title="t%v")
        cmd, props, msg = parse_annotation(buf.getvalue())
        assert props["file"] == "p%25q"
        assert props["title"] == "t%25v"
        assert msg == "100%25 done"

    def test_message_newlines_flattened(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            emit("error", "line1\nline2\r\nline3", title="t")
        out = buf.getvalue().strip()
        assert "\n" not in out and "\r" not in out  # single-line annotation
        cmd, props, msg = parse_annotation(out)
        assert msg == "line1 line2  line3"


class TestMaskTruePositives:
    """Values assigned to *key/token/secret/password/passwd names get masked."""

    def test_assignment_forms(self):
        for line in (
            "TOKEN=AbCdEfGhIjKlMnOpQ",
            "API_KEY: AbCdEfGhIjKlMnOpQ",
            "ENCRYPTION_KEY=shortvalue",     # ':'/'=' separator: mask any value
            "master_password=shortvalue",
        ):
            out = mask(line)
            assert "***" in out, f"not masked: {line!r} -> {out!r}"
            assert line.split("=")[-1].split(": ")[-1] not in out, f"leaked: {out!r}"

    def test_space_separated_secret_shaped(self):
        # The reviewer's round-1 leak: space-separated values after a
        # key/token name must be masked when secret-shaped.
        for line in (
            "GITHUB_TOKEN ghp_AbCdEfGhIjKlMnOpQ",
            "TOKEN AbCdEfGhIjKlMnOpQ",
            "master_password abcdefghijklmnop",   # >=16 run, single case ok
            "client_secret AbCdEfGhIjKlMnOpQ",
        ):
            out = mask(line)
            assert "***" in out, f"not masked: {line!r} -> {out!r}"

    def test_jwt_dot_form_masked(self):
        line = "TOKEN abc.DEF.ghiJKLmnoPQRstu"  # >=16 run incl. dots
        out = mask(line)
        assert "***" in out and "abc.DEF" not in out


class TestMaskFalsePositives:
    """Diagnostics must survive; pure dictionary words are not secrets."""

    SAFE = [
        "FATAL: password authentication failed",
        "ERROR key 'x' not found",
        "expected keyring count 2",
        "key file permissions too open",
        "keygen.go:12: unused variable",
        "monkey patch applied",
        "Traceback (most recent call last):",
        "exit code 1",
        "tests/test_x.py::tests.test_x.TestY::test_z",
        "1 failed, 814 passed in 12.34s",
        "npm WARN deprecated pkg@1.0.0",
        "TOKEN abc",                       # short value, not secret-shaped
        "token expired",
        "secret not found",
        "keyring file missing",
    ]

    def test_diagnostics_untouched(self):
        for line in self.SAFE:
            assert mask(line) == line, f"over-masked: {line!r} -> {mask(line)!r}"


class TestShellCap:
    """GitHub's runner drops annotations beyond 10 per check-run."""

    def _run(self, lines, tail=20):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8") as fh:
            fh.writelines(ln + "\n" for ln in lines)
            path = fh.name
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                count = annotate_shell(path, tail=tail)
            return count, [ln for ln in buf.getvalue().splitlines() if ln.strip()]
        finally:
            os.unlink(path)

    def test_diagnostic_heavy_log_capped(self):
        lines = [f"ERROR step {i} failed" for i in range(30)]
        count, out = self._run(lines)
        assert count == MAX_ANNOTATIONS
        assert len(out) == MAX_ANNOTATIONS
        # Last emitted line is the most recent diagnostic.
        _, props, msg = parse_annotation(out[-1])
        assert "step 29" in msg

    def test_no_diagnostics_falls_back_to_tail_capped(self):
        lines = [f"noise {i}" for i in range(50)]
        count, out = self._run(lines)
        assert count == MAX_ANNOTATIONS
        assert len(out) == MAX_ANNOTATIONS
        _, props, msg = parse_annotation(out[-1])
        assert msg == "noise 49"

    def test_secrets_masked_in_shell_tail(self):
        lines = ["startup", "GITHUB_TOKEN ghp_AbCdEfGhIjKlMnOpQ failed login"]
        count, out = self._run(lines)
        assert count == 1
        assert "ghp_AbCdEf" not in out[0]
        assert "***" in out[0]

    def test_missing_log_returns_zero(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            assert annotate_shell("/nonexistent/step.log") == 0
        assert buf.getvalue() == ""


class TestJunitCap:
    def test_cap_marker_emitted(self):
        tcs = [
            {"attrs": {"file": f"tests/test_{i}.py", "line": "1",
                       "classname": f"tests.test_{i}.T", "name": f"test_{i}"},
             "text": f"failure {i}"}
            for i in range(MAX_ANNOTATIONS + 3)
        ]
        count, lines = run_junit(tcs)
        assert count == MAX_ANNOTATIONS
        # One extra line: the cap-reached marker.
        assert len(lines) == MAX_ANNOTATIONS + 1
        _, props, msg = parse_annotation(lines[-1])
        assert unescape_attr(props["title"]) == "ci-annotations: cap reached"
        assert "truncated" in msg
