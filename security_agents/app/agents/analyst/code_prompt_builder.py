def build_code_analysis_prompt(
    event,
    suspected_file: str,
    suspected_symbol: str,
    code_context: str,
) -> str:
    return f"""
Ты — аналитик безопасности исходного кода.

Твоя задача:
1. Изучить предоставленный фрагмент исходного кода.
2. Определить, связана ли наблюдаемая атака с реальной уязвимостью в данном кодовом пути.
3. Не предлагать автоматическое изменение кода.
4. Вернуть только JSON-объект.
5. Все текстовые поля в JSON заполняй строго на русском языке.

Контекст инцидента:
- method: {event.method}
- uri: {event.uri}
- status_code: {event.status_code}
- observer_decision: {event.observer_decision}
- suspicion_score: {event.suspicion_score}
- jwt_kid: {event.jwt_kid}
- matched_patterns: {event.features.matched_patterns}

Цель анализа кода:
- suspected_file: {suspected_file}
- suspected_symbol: {suspected_symbol}

Верни JSON строго с такими полями:
{{
  "code_risk_level": "low|medium|high|critical",
  "code_vulnerability_confirmed": true,
  "static_analysis_summary": "краткое объяснение на русском языке",
  "fix_recommendation": "краткая рекомендация на русском языке"
}}

Source code:
```python
{code_context}
```
""".strip()
