# Маяк за обратным прокси (nginx, Caddy)

Зачем: открыть Маяк по красивому имени с настоящим сертификатом
(`https://mayak.example.com`). Тогда браузер не ругается на самоподписанный
сертификат, а ключи доступа (passkeys) работают с любого компьютера, не только
с `localhost`.

Маяк сам умеет HTTPS (`--https-port`), и прокси не обязателен. Прокси удобен,
когда на сервере уже стоит nginx или Caddy, который получает сертификаты
Let's Encrypt.

## 1. Маяк: кому верить

Прокси передаёт Маяку три заголовка:

- `X-Forwarded-For` — адрес клиента;
- `X-Forwarded-Proto` — пришёл ли браузер по HTTPS;
- `X-Forwarded-Host` — какое имя набрал браузер.

Маяк верит этим заголовкам только от адресов из `TRUSTED_PROXIES`. От
остальных они не учитываются. Иначе любой клиент мог бы подставить чужой адрес
и обойти блокировку подбора пароля или запутать журнал действий.

Прокси на том же компьютере (Windows-служба):

```powershell
.\install.ps1 -ListenAddress 127.0.0.1 -TrustedProxies 127.0.0.1 -AllowedHosts mayak.example.com
```

Linux или Docker: переменные `TRUSTED_PROXIES=127.0.0.1` и
`ALLOWED_HOSTS=mayak.example.com`, либо флаги `--trusted-proxies` и
`--allowed-hosts` у `mayak serve`.

- В `TRUSTED_PROXIES` пишутся адреса или сети через запятую (`10.0.0.5`,
  `10.0.0.0/24`). Значения `*` и `0.0.0.0/0` не принимаются: сервер с ними не
  запустится.
- `ALLOWED_HOSTS` — имя, которое набирает браузер. Без него Маяк ответит на
  чужое имя отказом (защита A9).
- `-ListenAddress 127.0.0.1` закрывает Маяк от сети напрямую: снаружи к нему
  можно попасть только через прокси.

## 2. Caddy

Caddy сам получает сертификат и сам передаёт нужные заголовки:

```
mayak.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

## 3. nginx

```nginx
server {
    listen 443 ssl;
    server_name mayak.example.com;
    ssl_certificate     /etc/letsencrypt/live/mayak.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/mayak.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host              $host;
        proxy_set_header X-Forwarded-For   $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host  $host;
        # живая панель работает через WebSocket (/ws)
        proxy_http_version 1.1;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 1h;
    }
}
```

В `X-Forwarded-For` подставлен `$remote_addr`, а не `$proxy_add_x_forwarded_for`.
Так клиент не сможет дописать в заголовок свой адрес. Маяк в любом случае берёт
адрес справа, ближайший к прокси.

## 4. Проверка

1. Откройте `https://mayak.example.com`, войдите и откройте журнал действий.
   В колонке «Адрес» у вашего входа должен стоять адрес вашего компьютера, а
   не `127.0.0.1`.
2. Аватар внизу слева → «Ключи доступа → Добавить…». Ключ привязывается к имени
   `mayak.example.com` и работает только на нём.
3. Если ключ добавить не удаётся с сообщением о HTTPS, прокси не передаёт
   `X-Forwarded-Proto: https` или его адреса нет в `TRUSTED_PROXIES`.

Syslog от роутеров через HTTP-прокси не идёт: роутеры шлют его прямо на порт
5514 Маяка (см. SYSLOG.md).
