# Оглавление — Подготовка к Hard-комнатам TryHackMe/HTB (7 файлов)

Это прямое продолжение пробелов, обозначенных ранее: продвинутый AD, глубокая бинарная эксплуатация, продвинутый веб, практическая крипто-эксплуатация, умение адаптировать чужие эксплойты, и стратегия работы над сложными задачами.

1. **01_AD_ACL_Abuse_Kerberos_Delegation.md** — ACL abuse (GenericAll/WriteDACL/ForceChangePassword), три типа Kerberos delegation, RBCD-атака целиком с командами
2. **02_AD_ADCS_DCSync_GoldenTickets.md** — ADCS и ESC1-8, DCSync, Golden/Silver/Diamond Ticket, полный порядок действий для hard AD-комнаты
3. **03_Binary_Exploitation_Advanced_Heap_ROP.md** — format string атаки (включая запись через %n), heap exploitation (UAF, double free, tcache poisoning), практическое построение ROP-цепочек, ret2libc
4. **04_Web_Advanced_Deserialization_SSTI_Smuggling.md** — Insecure Deserialization (PHP/Python/Java), SSTI (Jinja2/Twig/FreeMarker), HTTP Request Smuggling (CL.TE/TE.CL), GraphQL-атаки, Race Conditions
5. **05_CTF_Crypto_RSA_Attacks.md** — факторизация, атака Винера, Common Modulus, Håstad's Broadcast, Fermat factorization, padding oracle практически, length extension атаки
6. **06_Exploit_Adaptation_Reading_PoCs.md** — как читать чужой эксплойт, чинить Python 2→3, пересчитывать офсеты под свою цель, систематическая отладка "не работающего" эксплойта
7. **07_Hard_Room_Strategy_Mindset.md** — методология энумерации для hard, ведение заметок, избегание rabbit holes, паттерны hard-комнат, тайм-менеджмент

## Честная оценка: этого хватит?

**Да, для понимания механики и наличия правильного playbook'а под рукой** — теперь у тебя есть словарь, команды и понимание "почему" для большинства техник, которые реально встречаются в hard THM/HTB-комнатах.

**Нет, само по себе чтение не заменит практику.** Три вещи, которые дают только повторяющиеся попытки на реальных машинах:
- Скорость распознавания паттерна ("это выглядит как ESC1" за секунды, а не за 10 минут листания заметок)
- Умение импровизировать, когда цель не подходит ни под один известный паттерн из заметок
- Устойчивость к застреванию — умение не сдаваться после первой неудачной попытки

## Рекомендуемый следующий шаг
Взять 2-3 конкретные hard-комнаты (TryHackMe: например, из линеек Offensive Pentesting или Red Team Path; HTB: любые box'ы с рейтингом Hard) и пройти их **с этими файлами открытыми рядом**, а не прочитать всё заранее целиком. Знания закрепляются в момент применения, а не в момент чтения.
