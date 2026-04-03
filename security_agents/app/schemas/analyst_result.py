from typing import Optional

from pydantic import BaseModel


class AnalystResult(BaseModel):
    event_id: str
    is_threat: bool
    attack_type: str
    confidence: float
    severity: str
    exploitation_status: str
    reasoning_summary: str
    recommended_action: str
    human_message: str
    raw_model_output: str

    code_analysis_performed: bool = False
    code_risk_level: Optional[str] = None
    code_vulnerability_confirmed: Optional[bool] = None
    suspected_file: Optional[str] = None
    suspected_symbol: Optional[str] = None
    static_analysis_summary: Optional[str] = None
    fix_recommendation: Optional[str] = None