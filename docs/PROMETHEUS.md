# Prometheus и Grafana (SPEC M11)

Маяк может отдавать состояние парка в формате Prometheus. Данные берутся из
базы Маяка — это то, что записал последний опрос; к роутерам при этом
запросов нет.

## Включить

1. Settings → Integrations → **Prometheus metrics** → `on`.
2. API Keys → новый ключ: роль **viewer** (больше не нужно), при желании
   только нужные сайты. Ключ показывается один раз — сохраните его.
3. В `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: mayak
    scheme: http            # https, если Маяк слушает HTTPS
    metrics_path: /metrics
    scrape_interval: 60s    # чаще опроса Маяка смысла нет
    authorization:
      type: Bearer
      credentials: mkk_...  # ключ из шага 2
    static_configs:
      - targets: ['192.0.2.223:3000']
```

4. Перезапустить Prometheus и открыть его страницу Status → Targets (в
   версии 3 — Status → Target health):
   строка `mayak` должна быть **UP**. Проверить можно и без Prometheus —
   той же машиной, с вашим адресом и ключом:

   ```bash
   curl -H "Authorization: Bearer mkk_..." http://192.0.2.223:3000/metrics
   ```

**Маяк по HTTPS.** Укажите `scheme: https` и порт HTTPS. Самоподписанному
сертификату Маяка Prometheus не поверит; скопируйте на его машину файл
`tls/self-signed.crt` из каталога данных Маяка и добавьте рядом с
`authorization`:

```yaml
    tls_config:
      ca_file: /etc/prometheus/mayak.crt
```

Самоподписанный сертификат Маяк раз в год меняет — файл придётся
скопировать заново. Со своим сертификатом (`docs/INSTALL.md`, «HTTPS»)
этого не нужно.

## Если строка не UP

| Ответ | Что делать |
|---|---|
| нет соединения | Маяк не запущен, слушает только `127.0.0.1` или порт закрыт в firewall |
| 401 | ключ набран с ошибкой, отозван или истёк |
| 404 | настройка **Prometheus metrics** выключена |
| 421 | в `targets` имя, которого Маяк не знает: взять IP-адрес или добавить имя в `ALLOWED_HOSTS` (`docs/INSTALL.md`) |

Если Маяк слушает только `127.0.0.1`, Prometheus должен
стоять на том же компьютере, или Маяк нужно открыть в сеть (`HOST`) — это
отдельное решение.

## Что отдаётся

| Метрика | Что это |
|---|---|
| `mayak_device_up` | 1 — последний опрос застал устройство в сети |
| `mayak_device_cpu_percent`, `mayak_device_memory_percent` | загрузка CPU, занятая RAM, % |
| `mayak_device_temperature_celsius`, `mayak_device_voltage_volts` | датчики |
| `mayak_device_uptime_seconds` | время работы |
| `mayak_interface_running` | 1 — интерфейс работает (выключенные не отдаются) |
| `mayak_interface_rx_bps`, `mayak_interface_tx_bps` | трафик, бит/с, между двумя последними опросами |
| `mayak_interface_poe_watts` | мощность PoE |
| `mayak_build_info` | версия Маяка |

Метки: `device`, `host`, `site`, у интерфейсов ещё `interface`.
Если в Маяке два устройства с одинаковыми именем, адресом и сайтом
(например, один роутер по SSH и по SNMP), добавленное позже получает ещё
метку `id` — номер из адреса его страницы.

Устройство на паузе не отдаётся вовсе. У устройства не в сети остаётся
только `mayak_device_up` со значением 0: остального никто не измерял, на
графиках в это время пропуск.

## Что проверено

Ответ `/metrics`, ключ, имена и HTTPS с самоподписанным сертификатом
проверены на тестовом сервере командой `curl`. Сам Prometheus и Grafana к
Маяку ещё не подключали.

## Описание API

`GET /api/openapi.json` — описание всех запросов API в формате OpenAPI 3.1
(тоже с ключом). Его понимают Postman, Swagger UI, генераторы клиентов.
