import operator
from typing import Annotated, Literal
from typing_extensions import TypedDict
from pydantic import BaseModel


class InvState(TypedDict, total=False):
    org_id: int
    incident_id: int
    investigation_id: int
    depth: str                       # "quick" or "deep"
    facts: dict
    log_findings: dict
    intel: dict
    knowledge: list
    techniques: list
    correlation: dict
    risk: dict
    report: dict
    errors: Annotated[list, operator.add]


class LogFindings(BaseModel):
    pattern_summary: str
    notable_indicators: list[str]
    possible_benign_explanations: list[str]

class Action(BaseModel):
    action: str
    priority: Literal["immediate", "soon", "routine"]
    requires_approval: bool


class IncidentReport(BaseModel):
    title: str
    executive_summary: str
    timeline: list[str]
    assessment: str
    mitre_techniques: list[str]
    recommended_actions: list[Action]
    evidence_used: list[str]
    confidence: Literal["low", "medium", "high"]
    limitations: str