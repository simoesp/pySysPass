"""Parse pytest JUnit XML and emit GitHub Actions check-run annotations.

Used in CI workflows (if: failure()) to surface failure details as ::error
annotations: job logs live on *.blob.core.windows.net, which the host's
default-deny egress blocks, so annotations are the only failure channel
through api.github.com. One annotation per failed test, capped at GitHub's
hard limit of 10 annotations per check-run.

Values matching key/token patterns are masked; nothing else is printed.
"""
import os
import re
import sys
import xml.etree.ElementTree as ET

MAX_ANNOTATIONS = 10
# GitHub actions/toolkit caps annotations at 10 per check-run and drops any
# beyond that, so a card-level cap of 40 would silently lose #11 onward.
# GitHub's workflow-command parser splits the header at the first '::' inside
# attribute values (non-greedy props group), so ':' must be escaped as %3A in
# file/line/title. ',' '%' and newlines are also unsafe in attribute values.
UNSAFE_IN_TITLE = re.compile(r"[,\r\n]")
# Anything that looks like a secret name, or an inline assignment to one,
# gets its value masked before it reaches an annotation.
SECRET_NAME = re.compile(r"(?i)(secret|token|password|passwd|api[_-]?key|private[_-]?key|keyring)")
# Matches 'name=value', 'name: value', and 'name value' (space-separated)
# where the name contains key/token/secret/password/passwd. For whitespace
# separators the value must look secret-shaped: >=16 chars with mixed-case
# alphanumerics (like real API tokens, JWTs, passwords) — pure lowercase
# dictionary words like "authentication" are diagnostics, not secrets.
TOKEN_VALUE = r"(?=[A-Za-z0-9+/._\-]*[A-Z])(?=[A-Za-z0-9+/._\-]*[a-z])[A-Za-z0-9+/._\-]{16,}(?![A-Za-z0-9])"
SECRET_ASSIGN = re.compile(
    r"(?i)((?:[A-Za-z0-9_\-]*(?:key|token|secret|password|passwd)[A-Za-z0-9_\-]*)"
    r"(?:[=:]\s*|\s+(?=" + TOKEN_VALUE + r")))"
    r"(?:" + TOKEN_VALUE + r"|\S+)"
)


def mask(text: str) -> str:
    return SECRET_ASSIGN.sub(r"\1***", text)


def emit(kind: str, message: str, file_path: str = "", line: str = "", title: str = "") -> None:
    # GitHub's parser reads annotation properties up to the first ',' or the
    # end of the header, so attribute values must not contain commas, '%',
    # newlines, or ':' (which splits the non-greedy props group). Escape ':'
    # as %3A in attribute values; message body may keep '::'.
    def clean(v: str) -> str:
        if not v:
            return v
        # Escape '%' first so the later %3A / %25 substitutions survive.
        v = v.replace("%", "%25")
        v = UNSAFE_IN_TITLE.sub(" ", v)  # remaining: ',' and newlines
        v = v.replace(":", "%3A")  # escape ':' in attribute values
        return v

    attrs = ",".join(f"{k}={clean(v)}" for k, v in (("file", file_path), ("line", line), ("title", title)) if v)
    message = message.replace("%", "%25").replace("\r", " ").replace("\n", " ")
    print(f"::{kind}{(' ' + attrs) if attrs else ''}::{message}")


def annotate_junit(xml_path: str) -> int:
    root = ET.parse(xml_path).getroot()
    count = 0
    for tc in root.iter("testcase"):
        failure = tc.find("failure") if tc.find("failure") is not None else tc.find("error")
        if failure is None:
            continue
        if count >= MAX_ANNOTATIONS:
            emit("error", f"more failures truncated ({title_of(tc)} …)", title="ci-annotations: cap reached")
            break
        file_path = tc.get("file", "")
        if not file_path:
            # Older pytest omits file=; derive it from the dotted classname.
            file_path = tc.get("classname", "").replace(".", "/") + ".py"

        message = (failure.get("message") or failure.text or "").strip().splitlines()
        first = message[0] if message else "test failed"
        if len(first) > 200:
            first = first[:200] + "…"
        classname = tc.get("classname", "")
        name = tc.get("name", "")
        # A title of "<file>::<class>::<test>" can exceed GitHub's 140-char
        # title limit; the full nodeid loses no signal when shortened to
        # "<class short part>::<test>" for long paths.
        nodeid = f"{file_path}::{classname}::{name}"
        if len(nodeid) > 140:
            nodeid = f"{classname.rsplit('.', 1)[-1]}::{name}"[:140]
        emit("error", mask(first), file_path=file_path, line=tc.get("line", ""), title=nodeid)
        count += 1
    return count


def title_of(tc):
    return tc.get("name", "?")


def annotate_shell(log_path: str, tail: int = 20) -> int:
    """Annotate the last `tail` relevant lines of a failed shell step log."""
    if not os.path.exists(log_path):
        return 0
    with open(log_path, errors="replace") as fh:
        lines = [ln.rstrip() for ln in fh if ln.strip()]
    # Keep only lines that look like diagnostics; if none do, keep the tail.
    diagnostic = re.compile(
        r"(?i)(error|fail|refused|denied|timeout|Traceback|Exception|exit code|not found|unavailable)"
    )
    relevant = [ln for ln in lines if diagnostic.search(ln)]
    # Fallback when no diagnostic lines exist. A diagnostic-heavy log can
    # exceed the per-check-run cap, so keep only the last MAX_ANNOTATIONS
    # relevant lines here (matches annotate_junit's cap semantics).
    chosen = (relevant or lines)[-min(tail, MAX_ANNOTATIONS):]
    for i, ln in enumerate(chosen, 1):
        if len(ln) > 300:
            ln = ln[:300] + "…"
        emit("error", mask(ln), title=f"shell step log {i}/{len(chosen)}")
    return len(chosen)


def main() -> None:
    xml_path = os.environ.get("RESULTS_XML", "")
    log_path = os.environ.get("STEP_LOG", "")
    done = 0
    if xml_path:
        if os.path.exists(xml_path):
            done += annotate_junit(xml_path)
        else:
            print(f"RESULTS_XML {xml_path} not found; no annotations emitted", file=sys.stderr)
    if log_path:
        done += annotate_shell(log_path)
    if not done:
        emit("error", "step failed but no failure detail was captured (see step outputs above)",
             title="ci-annotations: no detail")


if __name__ == "__main__":
    main()
