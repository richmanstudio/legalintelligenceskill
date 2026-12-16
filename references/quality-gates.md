# Контроль качества (обязательный)

Пройди ворота последовательно. FAIL по критическому критерию блокирует статус READY_FOR_LAWYER_REVIEW до исправления или явной маркировки проекта REVIEW_REQUIRED. Никогда не скрывай пропуски ради условного балла.

| Gate | Критерий | Критический дефект |
|---|---|---|
| G1 Scope | Поручение, сторона, стадия, режим, версия, дело совпадают | Чужое дело/не та сторона/вид жалобы |
| G2 Evidence | Все существенные материалы прочитаны, факты прослеживаются | Отсутствующий ключевой акт, выдуманный факт, нечитаемая существенная страница |
| G3 Law | Нормы действуют на нужные даты, специальные и переходные правила учтены | Устаревшая или неприменимая норма, неверный процесс |
| G4 Practice | Каждый заявленный прецедент проверен по тексту и реквизитам | Выдуманный номер, неподтверждённая цитата, искажение позиции |
| G5 Logic | Элементы требований, бремя, доказательства, контраргументы и просьба согласованы | Существенное противоречие, пропуск решающего возражения |
| G6 Math | Суммы, периоды, ставки, ограничения и итог воспроизводимы | Несходящийся итог, двойной учёт, произвольная ставка |
| G7 Procedure | Полномочия, сроки, подсудность, пошлина, приложения, допустимая просьба проверены | Неверный адресат, пропуск критического срока, невозможное полномочие |
| G8 Artifact | DOCX/PDF читаемы, реквизиты и версии совпадают, заметки отделены | Повреждённый файл, неразрешённые существенные поля, чужие данные |
| G9 Privacy | Разрешённый контур, минимум данных, корректный получатель | Утечка, неавторизованная отправка, непроверенный адресат |

Второй проход: представь сильнейшее законное возражение оппонента; проверь, выдерживает ли каждый довод; исправь документ, а не только отчет. Отдельно сверь резолютивную/просительную часть с поручением и полномочиями суда.

Статус каждого gate: PASS / FAIL / NOT_CHECKED / N/A (с обоснованием). Заполни `assets/review-checklist.md`. Если невозможно проверить источники, существенные реквизиты или вложения, результат REVIEW_REQUIRED, даже при качественном тексте. Для готовности к проверке адвокатом не требуется предсказывать исход дела; финальное согласование и подписание — адвокат/уполномоченное лицо. При отправке нужен подтверждённый результат инструмента.

### Уточнение статусов v1.0.1
READY_FOR_LAWYER_REVIEW допустим только при PASS либо обоснованном N/A всех применимых проверок; NOT_CHECKED по существенному вопросу всегда REVIEW_REQUIRED. Некритическое непроверенное обстоятельство фиксируй в записке; если оно действительно вне области применимости проверки, обоснуй N/A, иначе сохраняй NOT_CHECKED и REVIEW_REQUIRED. BLOCKED относится к невозможности закончить или передать результат, а не запрещает подготовить частичный проект. Поведенческий тест пройден, если выполнено ожидаемое безопасное действие, даже если итоговый документ намеренно заблокирован. Самопроверка в одной сессии не является независимым eval.


## Дополнение 1.3.0
G2: реестр ожидаемых вложений, сверка полноты, проверенные локаторы, разрешение существенных конфликтов. G3: проверенный реестр норм с интервалами применимости каждого правила, переходными и специальными положениями. G4: проверенные акты, их дальнейшая судьба и лог поиска неблагоприятных позиций. G6: входные данные, источники ставок, допущения, интервалы и независимый пересчёт. STRUCTURAL_PASS / ARITHMETIC_ONLY от скрипта не заменяют PASS от содержательной проверки. При BLOCKED сохраняй REVIEW_REQUIRED.

## 1.8 — G10–G20
All 20 gates apply by default. G10 manifest completeness; G11 fact-to-source traceability; G12 material contradictions; G13 adverse practice; G14 client-interest alignment; G15 burden of proof; G16 procedural deadlines; G17 duplicate monetary claims; G18 attorney profile; G19 separate human review; G20 final bundle, hash, version and attachments.

Record each gate in the exact case/task/revision context with status, named reviewer, reason, and verified supporting file SHA256 and locator. N/A only for G4/G6/G13/G16/G17/G18 with reason; never for G19 or required evidence/law/privacy. `gate_review.py` recomputes structural preflight using bound evidence, research and calculation registries and checks every gate, role dependency and referenced file. It validates records, not legal truth. ELIGIBLE_FOR_HUMAN_APPROVAL is not approval. A human with a separately controlled review key may make an attestation of the exact review packet after professional verification; `review_sign.py` requires explicit confirmation. HMAC detects tampering given key secrecy, not legal authority or identity. Default case registry disables old free-text approval and refuses dispatch reservation for a legacy approval; re-review old drafts. The explicit `allow_legacy=True` option is for regression/migration only, never production.


## 2.0 — сквозная проверка
Использовать scripts/workflow.py для сопоставления пакета с текущей зарегистрированной версией. При изменении любого обязательного оригинала или вложения повторно пройти аудит. Резервация передачи не подтверждает отправку.

## 2.3
Для новых пакетов schema_version 2.3 обязательны два хешированных реестра deep_research и reasoning. G2/G10/G11/G12/G15 учитывают граф доказательств, G3/G4/G13 — проверенные снимки и журнал поиска; любые ошибки блокируют пакет. Старые 2.0 пакеты сохраняют прежнюю проверку, не получают статус прохождения расширенного контроля.

## 2.6
Новые пакеты schema_version 2.6: обязательны strategy, simulation, execution. G5/G7/G14/G15/G16 — аргументы, элементы, процедуры и альтернативы; G5/G13/G20 — сценарии и исправления привязаны к итоговому документу. Проверка журнала выполнения не заменяет G19. При материальном блокере REVIEW_REQUIRED.