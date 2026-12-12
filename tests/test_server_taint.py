"""Taint-flow tests for JSP, ASP/ASPX, and CGI scripts.

These files do not live in an upload directory in these tests. The score must
come from the code itself, so a shell on a normal page path is still reported
at the same level as one that already looks out of place.
"""

from __future__ import annotations

from shellsweep.hunt import heuristics as h
from shellsweep.hunt.scanner import LEVEL_HIGH, RuleSet, scan

JSP = (
    '<%@ page import="java.io.*" %>\n'
    "<%\n"
    'String c = request.getParameter("c");\n'
    'Process p = Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", c});\n'
    "%>\n"
)

ASPX = (
    '<%@ Page Language="C#" %>\n'
    "<%\n"
    'string c = Request["c"];\n'
    'System.Diagnostics.Process.Start("cmd.exe", "/c " + c);\n'
    "%>\n"
)

CGI = '#!/bin/sh\necho "Content-Type: text/plain"\necho\nexec sh -c "$QUERY_STRING"\n'


def test_jsp_flow_points_at_both_lines() -> None:
    signals = h.detect_jsp_taint_flow(JSP)
    assert len(signals) == 1
    signal = signals[0]
    assert signal.rule_id == "heuristic.jsp_taint_flow"
    assert signal.weight == 35
    assert signal.line == 4  # the exec() call
    assert signal.source_line == 3  # the getParameter() read
    assert "getParameter" in signal.source_excerpt
    assert "exec" in signal.excerpt


def test_aspx_flow_is_detected() -> None:
    signals = h.detect_asp_taint_flow(ASPX)
    assert [signal.rule_id for signal in signals] == ["heuristic.asp_taint_flow"]
    assert signals[0].line == 4
    assert signals[0].source_line == 3


def test_cgi_flow_is_detected_on_one_line() -> None:
    signals = h.detect_cgi_taint_flow(CGI)
    assert [signal.rule_id for signal in signals] == ["heuristic.cgi_taint_flow"]
    assert signals[0].line == 4
    assert signals[0].source_line == 4


def test_flow_follows_an_intermediate_variable() -> None:
    source = (
        "<%\n"
        'String c = request.getParameter("c");\n'
        'String command = "/bin/sh -c " + c;\n'
        "Runtime.getRuntime().exec(command);\n"
        "%>\n"
    )
    signals = h.detect_jsp_taint_flow(source)
    assert len(signals) == 1
    assert signals[0].source_line == 2
    assert signals[0].line == 4


def test_flow_ignores_a_distant_sink() -> None:
    source = JSP.replace(
        "Process p = Runtime",
        "\n".join("// filler" for _ in range(10)) + "\nProcess p = Runtime",
    )
    assert h.detect_jsp_taint_flow(source, window=6) == []


def test_flow_requires_both_source_and_sink() -> None:
    assert h.detect_jsp_taint_flow("<% out.print(1); %>") == []
    assert h.detect_cgi_taint_flow("#!/bin/sh\nsystem('id')\n") == []


def test_neutral_jsp_page_reaches_high(make_tree, ruleset: RuleSet) -> None:
    root = make_tree({"app/dashboard.jsp": JSP})
    finding = next(f for f in scan(root, ruleset=ruleset, min_score=1).findings)
    assert finding.level == LEVEL_HIGH, finding.score
    assert any(reason.rule_id == "heuristic.jsp_taint_flow" for reason in finding.reasons)


def test_neutral_aspx_page_reaches_high(make_tree, ruleset: RuleSet) -> None:
    root = make_tree({"pages/about.aspx": ASPX})
    finding = next(f for f in scan(root, ruleset=ruleset, min_score=1).findings)
    assert finding.level == LEVEL_HIGH, finding.score


def test_neutral_cgi_script_reaches_high(make_tree, ruleset: RuleSet) -> None:
    root = make_tree({"cgi/status.cgi": CGI})
    finding = next(f for f in scan(root, ruleset=ruleset, min_score=1).findings)
    assert finding.level == LEVEL_HIGH, finding.score
