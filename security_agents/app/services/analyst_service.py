from app.agents.analyst.code_risk_analyzer import CodeRiskAnalyzer
from app.agents.analyst.mistral_client import MistralAnalystClient
from app.agents.analyst.normalizer import normalize_analyst_result
from app.agents.analyst.prompt_builder import build_user_prompt, load_system_prompt
from app.config import settings
from app.schemas.analyst_result import AnalystResult
from app.storage.jsonl_store import append_jsonl


class AnalystService:
    def __init__(self) -> None:
        self.client = MistralAnalystClient()
        self.code_risk_analyzer = CodeRiskAnalyzer()
        self.output_path = settings.data_dir / "analyst_results.jsonl"

    def analyze_event(self, observer_event):
        if observer_event.observer_decision == "normal":
            return None

        system_prompt = load_system_prompt()
        user_prompt = build_user_prompt(observer_event)

        raw_result = self.client.analyze(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            event=observer_event,
        )

        normalized = normalize_analyst_result(raw_result, observer_event)

        if isinstance(normalized, AnalystResult):
            analyst_result = normalized
        else:
            analyst_result = AnalystResult(**normalized)

        if self.code_risk_analyzer.should_run(observer_event, analyst_result):
            code_result = self.code_risk_analyzer.analyze(observer_event, analyst_result)
            analyst_result = analyst_result.model_copy(update=code_result)

        append_jsonl(self.output_path, analyst_result)
        return analyst_result