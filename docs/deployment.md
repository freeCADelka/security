# Развёртывание владельцем

Конфигурация применяется с журналом deployment-state.json; актуальные результаты см. в отчёте развёртывания.
Четырёхрепозиторный deploy.py не затрагивает scad_lira. Его отдельно перенесли штатным API по дополнению № 1; история и видимость сохранены.
Скрипт допускает только четыре новых репозитория в freeCADelka и отказывается затронуть
существующий репозиторий без совпадения ID с журналом собственного создания.

## До применения

1. Выполните `gh auth login --hostname github.com --web --scopes admin:org,workflow`.
   Проверьте `gh api user --jq .login` — jatvardur28. Не копируйте токен в файлы/чат.
2. Откройте https://github.com/account/organizations/new?plan=free, создайте **freeCADelka**
   на GitHub Free. Email владельца и принятие условий выполняет владелец. Не выбирайте другое имя.
3. Organization Settings → Authentication security → Require two-factor authentication.
   Сохраните recovery codes отдельно. Автоматически включать 2FA аккаунта скрипт не будет.
4. Settings → Member privileges: Base permission = No permission; Repository creation = Owners only;
   Repository deletion and transfer / visibility changes = Owners only. Уточните названия в текущем UI.
5. Settings → Actions → General: Require approval for all outside collaborators; workflow permissions
   read-only; запретить Actions создавать/одобрять PR. Скрипт дополнительно ограничит разрешённые Actions.
6. Проверьте содержимое четырёх репозиториев и отчёт публикации. Manifest фиксирует SHA256 каждого файла.
   Любое изменение после проверки делает manifest недействительным.

## Bootstrap и Production

Bootstrap: main через PR и три проверки, force push/delete запрещены, замечания должны быть разрешены.
Независимые ревью и обязательный CODEOWNERS пока выключены; владелец может обходить branch protection.
Это временное исключение, которое требует явного согласования владельца и даты окончания ≤14 дней.
Каждый обход фиксируйте в журнале с причиной и SHA. Критический trusted gate блокируется при пустых
reviewer pools; исключение владельца не превращает изменение в независимую проверку.
До инженерной верификации допускаются только проверенные программные Preview, без инженерного допуска. Срок скрипт записывает, но автоматически права не меняет:
владелец должен перевести в Production либо остановить изменения и отдельно согласовать продление.

Production: реальные разные technical/engineering reviewers с write на соответствующих репозиториях,
списки reviewers в защищённом hub, актуальный CODEOWNERS, независимое одобрение и last-push approval,
enforce_admins=true. Скрипт проверяет людей и права до включения. До этого Production не активируется.
Для чувствительных изменений trusted gate требует обе группы; после подачи review перезапустите
Trusted policy через Actions UI (review event не исполняет HEAD с доверенными правами).

## Повторяемые команды

Из каталога пакета freeCADelka, в подготовленном Python venv:

```powershell
python repos/security/scripts/deploy.py --sources repos
python repos/security/scripts/deploy.py --sources repos --apply --mode bootstrap --manifest reports/publication-manifest.json --state deployment-state.json --ack-bootstrap-owner-bypass --bootstrap-expires 2026-12-30
```

Первую команду можно выполнять без сети. Вторую — только после согласования конкретного исключения.
Дата приведена для подготовки 16.12.2026; при более позднем запуске выберите новый срок ≤14 дней.
Журнал deployment-state.json хранит ID созданных репозиториев и этапы; храните его приватно.
Скрипт не удаляет объекты при частичном сбое. Если коммит уже появился, а запись initialized не успела
сохраниться, он остановится: владелец должен сопоставить SHA и журнал, затем восстановить запись вручную.
Для Production используйте тот же state и `--mode production` после назначения специалистов;
сначала обновите проверенный manifest под фактическую версию пакета. Исходники при повторной настройке
не перезаписываются: обновления после bootstrap вносятся только PR.

После применения проверьте реальные URL, main/default, Template Repository, Discussions, команды без
фиктивных участников, 2FA, member privileges, три успешных checks, protection и tag ruleset.
Проверьте тестовым fork/PR, что автор не может одобрить своё изменение и merge при красном gate запрещён.
Не отмечайте эти проверки выполненными до чтения результатов GitHub.


Доверенное задание отдельно имеет **statuses:write** только для публикации результата на точный
HEAD SHA PR с контекстом `freecadelka/trusted-policy`. Workflow check pull_request_target относится
к BASE и сам по себе не подходит для required check. HEAD-код не исполняется и не получает token.
Обычные PR jobs остаются contents:read. Branch protection ожидает источник GitHub Actions (app 15368).
Bandit сканирует tools/src/scripts и блокирует MEDIUM/HIGH без nosec. LOW предупреждения subprocess
в операторском deploy.py сохраняются в локальном отчёте: запуск gh/git без shell нужен по назначению,
но применение скрипта требует ручного ревью владельца; независимое ревью ещё не пройдено.

Локальные проверки повторяются `python repos/security/scripts/verify.py --sources repos`. После любых изменений обновляйте manifest только через реальные проверки.

Для повторной настройки существующих официальных репозиториев, включая C#-проект scad_lira,
используйте `scripts/configure_repository.py --repo scad_lira` для плана. Применение: добавьте
`--apply --mode bootstrap --ack-bootstrap-owner-bypass --expires 2026-12-30` только в пределах
согласованного исключения. Скрипт проверяет ID перенесённого репозитория и выбирает C#-проверки,
защищает независимые теги приложений, ограничивает Actions и требует запуска внешних PR по одобрению.
В Production он откажется работать без разных реальных проверяющих с правами и актуального CODEOWNERS.

GitHub по умолчанию блокирует `pull_request_target` в публичных репозиториях. Для доверенного
BASE-анализатора необходима отдельная Actions policy: `scripts/configure_workflow_policy.py`
показывает план, `--apply` применяет точный список пяти repository ID и путь
`.github/workflows/trusted-policy.yml` с событиями `pull_request_target` и `push`.
Это не разрешает исполнение HEAD, не открывает остальные workflow для привилегированного события
и не выдаёт приложению секреты. Изменение такого workflow требует проверки владельца и CODEOWNERS.
