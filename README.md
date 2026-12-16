[English](README.en.md) | **Русский**

# freeCADelka Security

Политики, повторяемая настройка GitHub и **детерминированный прототип** freeCADelka AI Auditor.
LLM-анализ не подключён, платных API нет. Аудитор не исполняет проверяемый код и не даёт
окончательного инженерного заключения. Результат — структурированный JSON со ссылками на строки,
правилами и необходимостью ручной проверки, без вывода секретов.

```powershell
python tools/ecosystem.py audit ../app-template
python tools/ecosystem.py validate ../app-template
python tools/secret_scan.py ../app-template
python -m pytest
```

[Архитектура аудитора](docs/ai-auditor.md) · [Модель угроз](docs/threat-model.md)
· [Режимы доступа и развёртывание](docs/deployment.md) · [Риски и ревью](docs/reviews.md)
· [Безопасность Actions](docs/actions.md). Скрипт `scripts/deploy.py` по умолчанию строит план;
применение требует действующей авторизации и уже созданной организации с точным именем freeCADelka.

Минимальный набор: Ruff/Pytest, Bandit, detect-secrets без сетевой проверки, pip-audit,
Dependabot, строгая схема и доверенный анализ PR. Смена стека требует адаптации;
CodeQL/Semgrep/Trivy/Scorecard добавляются при обоснованной пользе и не включены для вида.
