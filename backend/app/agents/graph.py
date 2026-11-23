
from functools import lru_cache

from langgraph.graph import StateGraph, START, END

from .state import InvState
from . import nodes


def route_after_risk(state: InvState) -> str:
    """Choose a template report for low risk and an LLM report otherwise."""
    level = state.get("risk", {}).get("level", "medium")

    return (
        "report_llm"
        if level in ("medium", "high", "critical")
        else "report_template"
    )


@lru_cache
def get_graph():
    g = StateGraph(InvState)

    g.add_node("coordinator", nodes.coordinator)
    g.add_node("log_analysis", nodes.log_analysis)
    g.add_node("threat_intel", nodes.threat_intel)
    g.add_node("correlation", nodes.correlation)
    g.add_node("risk", nodes.risk_assessment)
    g.add_node("report_llm", nodes.report_llm)
    g.add_node("report_template", nodes.report_template)

    g.add_edge(START, "coordinator")

    g.add_edge("coordinator", "log_analysis")
    g.add_edge("coordinator", "threat_intel")

    g.add_edge(
        ["log_analysis", "threat_intel"],
        "correlation"
    )

    g.add_edge("correlation", "risk")

    g.add_conditional_edges(
        "risk",
        route_after_risk,
        {
            "report_llm": "report_llm",
            "report_template": "report_template",
        },
    )

    g.add_edge("report_llm", END)
    g.add_edge("report_template", END)

    return g.compile()
