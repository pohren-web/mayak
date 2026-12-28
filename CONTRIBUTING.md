# Участнику · Contributing

## Прежде всего

1. **Чистая комната** (`docs/PROVENANCE.md`). Маяк написан по публичным
   описаниям. Нельзя приносить код, тексты, значки или снимки экрана
   коммерческих программ и нельзя подсматривать в их файлы.
2. **Ни лимитов, ни лицензионных проверок, ни телеметрии.** Наружу Маяк ходит
   только за открытыми списками, и каждый можно выключить.
3. **Никаких настоящих данных.** В коде, тестах и текстах — только адреса из
   RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) и частные
   сети по умолчанию, вымышленные имена. Вывод настоящего роутера сначала
   проходит через `scripts/mask-routeros-fixture.mjs`.

## Как начать

Нужны Go (версия — в `go.mod`) и Node.js 22 или новее (только для тестов).

```bash
npm ci
npm start        # http://localhost:3000, admin / admin, выдуманные роутеры
npm test         # сборка, тесты Go и проверка через HTTP
```

## Каким должно быть изменение

- Одно дело — один pull request, с тестом: он падает без исправления.
- Тест не ослабляется и не удаляется, чтобы стало зелёным.
- Всё, что пишет на роутер, идёт по пути из `docs/adr/0005-router-writes.md`
  (роль, сайт, подтверждение, журнал, аварийная остановка) и проверяется на
  виртуальном роутере (`docs/CHR.md`), а не на настоящем.
- Каждая надпись — на трёх языках (`public/js/i18n.js`); базу меняет только
  новый файл в `internal/store/migrations/`.
- Что изменилось для человека — строкой в `CHANGELOG.md`, раздел `Unreleased`.

Остальные правила и карта кода — `docs/DEVELOPING.md`.

Ваше изменение выходит под той же лицензией, что и Маяк: AGPL-3.0 (`LICENSE`).

## In English

Clean room, no licence checks, no telemetry, no real data (RFC 5737 addresses only).
`npm ci && npm test` must be green; a change comes with a test that fails
without it. Anything that writes to a router follows ADR-0005 and is checked on
a CHR, never on a real device. Issues in English are welcome.
Contributions are under the project's licence, AGPL-3.0.
