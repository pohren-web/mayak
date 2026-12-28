package notify

// What an event says, in the webhook's language (queue 52). The texts are
// built from the event's data when it is told, once per webhook. Names of
// events, the fields of "data" and texts that come from a router or a
// library (an error, a log line) are the same in every language.

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"mayak/internal/alerts"
	"mayak/internal/fleet"
)

// Langs a webhook can have; the first is the default.
var Langs = []string{"en", "ru", "uk"}

// say: the format of the language, filled in. The same values go to each
// format, in the same order (or by number: %[2]v).
func say(lang, en, ru, uk string, args ...any) string {
	f := en
	switch lang {
	case "ru":
		f = ru
	case "uk":
		f = uk
	}
	if len(args) == 0 {
		return f
	}
	return fmt.Sprintf(f, args...)
}

// english: also a webhook without a language.
func english(lang string) bool { return lang != "ru" && lang != "uk" }

// changedByShown: the accounts a text names; the data has them all.
const changedByShown = 5

// changedBy: who changed the configuration (queue 60), by the router's log.
func changedBy(lang string, data map[string]any) string {
	list, _ := data["changedBy"].([]any)
	switch logged, _ := data["logged"].(bool); {
	case !logged:
		return say(lang, "; the router sent no log for that time", "; журнала роутера за это время нет", "; журналу роутера за цей час немає")
	case len(list) == 0:
		return say(lang, "; its log names nobody", "; в журнале роутера никто не назван", "; у журналі роутера нікого не названо")
	}
	var parts []string
	for i, v := range list {
		if i == changedByShown {
			parts = append(parts, say(lang, "%d more", "ещё %d", "ще %d", len(list)-i))
			break
		}
		m, _ := v.(map[string]any)
		parts = append(parts, say(lang, "%v from %v (%v) ×%v", "%v с %v (%v) ×%v", "%v з %v (%v) ×%v", m["account"], m["from"], m["via"], m["changes"]))
	}
	return say(lang, "; by its log: ", "; по журналу роутера: ", "; за журналом роутера: ") + strings.Join(parts, ", ")
}

// notableKinds: what the kinds of internal/backup/notable.go mean.
var notableKinds = map[string][3]string{
	"service-on":      {"a service was switched on", "включена служба", "увімкнено службу"},
	"service-wider":   {"a service answers more addresses", "служба доступна с большего числа адресов", "служба доступна з більшої кількості адрес"},
	"drop-removed":    {"a firewall rule that drops was removed or switched off", "убрано или выключено запрещающее правило файрвола", "прибрано або вимкнено заборонне правило файрвола"},
	"drop-changed":    {"a firewall rule that drops was changed", "изменено запрещающее правило файрвола", "змінено заборонне правило файрвола"},
	"accept-added":    {"a new firewall rule lets everybody in to the router", "новое правило файрвола пускает к роутеру всех", "нове правило файрвола пускає до роутера всіх"},
	"port-forward":    {"a port is forwarded inside", "порт проброшен внутрь сети", "порт прокинуто всередину мережі"},
	"vpn-on":          {"a VPN server was switched on", "включён сервер VPN", "увімкнено сервер VPN"},
	"vpn-user":        {"a new VPN user", "новый пользователь VPN", "новий користувач VPN"},
	"dns-on":          {"the router answers DNS requests of others", "роутер отвечает на чужие запросы DNS", "роутер відповідає на чужі запити DNS"},
	"proxy-on":        {"a proxy was switched on", "включён прокси", "увімкнено проксі"},
	"snmp-on":         {"SNMP was switched on", "включён SNMP", "увімкнено SNMP"},
	"script-added":    {"a new script", "новый скрипт", "новий скрипт"},
	"scheduler-added": {"a new scheduler entry", "новое задание планировщика", "нове завдання планувальника"},
	"logging-removed": {"the log is no longer written or sent somewhere", "журнал куда-то больше не пишется или не отправляется", "журнал кудись більше не пишеться або не надсилається"},
	"account-new":     {"a new account on the router", "новая учётная запись на роутере", "новий обліковий запис на роутері"},
	"account-rights":  {"an account got full rights", "учётная запись получила полные права", "обліковий запис отримав повні права"},
}

func notableText(lang string, data map[string]any) string {
	var parts []string
	list, _ := data["changes"].([]any)
	for _, v := range list {
		m, _ := v.(map[string]any)
		kind := fmt.Sprint(m["kind"])
		w, ok := notableKinds[kind]
		if !ok {
			w = [3]string{kind, kind, kind}
		}
		s := say(lang, w[0], w[1], w[2])
		if n := fmt.Sprint(m["count"]); n != "1" {
			s += " ×" + n
		}
		parts = append(parts, s)
	}
	s := strings.Join(parts, "; ")
	if names, _ := data["accounts"].([]any); len(names) > 0 {
		var w []string
		for _, n := range names[:min(5, len(names))] {
			w = append(w, fmt.Sprint(n))
		}
		s += " (" + strings.Join(w, ", ") + ")"
	}
	return s
}

// foundText: the routers a scan found, by address and the name a neighbour
// table has for them.
func foundText(lang string, data map[string]any) string {
	list, _ := data["found"].([]any)
	var parts []string
	for i, v := range list {
		if i == dailyShown {
			parts = append(parts, say(lang, "%d more", "ещё %d", "ще %d", len(list)-i))
			break
		}
		m, _ := v.(map[string]any)
		one := fmt.Sprint(m["address"])
		if m["name"] != "" {
			one += fmt.Sprintf(" (%v)", m["name"])
		}
		parts = append(parts, one)
	}
	if len(parts) == 0 {
		return ""
	}
	return ": " + strings.Join(parts, "; ")
}

// Text: what an event says: one line, the morning summary several.
func Text(lang string, ev Event, d *fleet.EventDevice) string {
	p := func(en, ru, uk string, args ...any) string { return say(lang, en, ru, uk, args...) }
	who := ""
	if d != nil {
		who = fmt.Sprintf("%s (%s)", d.Name, d.Host)
	}
	x := func(k string) any { return ev.Data[k] }
	str := func(k string) string { s, _ := ev.Data[k].(string); return s }
	from := func() string { // an address and its country
		if c := str("country"); c != "" {
			return str("ip") + " (" + c + ")"
		}
		return str("ip")
	}
	list := func(k string) string { s, _ := ev.Data[k].([]string); return strings.Join(s, ", ") }
	iface := func(en, ru, uk string) string { // an interface and its comment
		s := p(en, ru, uk, x("interface"))
		if c := str("comment"); c != "" {
			s += " (" + c + ")"
		}
		return s
	}
	link := func() string { return iface("uplink %v", "канал %v", "канал %v") }
	switch ev.Type {
	case "device.offline":
		return p("%s is offline", "%s не отвечает", "%s не відповідає", who)
	case "device.not-accessible":
		return p("%s answers but cannot be read: %v", "%s отвечает, но не читается: %v", "%s відповідає, але не читається: %v", who, statusText(lang, x("to")))
	case "device.still-offline":
		return p("%s is still %v — for %v, last seen %v UTC", "%s всё ещё %v — уже %v, последний ответ %v UTC", "%s досі %v — уже %v, остання відповідь %v UTC",
			who, statusText(lang, x("status")), units(lang, fmt.Sprint(x("for"))), x("since"))
	case "device.online":
		return p("%s is back online", "%s снова на связи", "%s знову на зв'язку", who)
	case "device.resumed":
		if by := str("by"); by != "" {
			return p("%s: pause ended by %s, polled again", "%s: паузу снял(а) %s, роутер снова опрашивается", "%s: паузу зняв(-ла) %s, роутер знову опитується", who, by)
		}
		return p("%s: pause ended (its time ran out), polled again", "%s: пауза закончилась по времени, роутер снова опрашивается", "%s: пауза закінчилася за часом, роутер знову опитується", who)
	case "device.rebooted":
		return p("%s restarted (uptime %v)", "%s перезагрузился (работает %v)", "%s перезавантажився (працює %v)", who, x("uptime"))
	case "device.upgraded":
		return p("%s runs RouterOS %v now (was %v)", "%s: теперь RouterOS %v (была %v)", "%s: тепер RouterOS %v (була %v)", who, x("to"), x("from"))
	case "device.flagged":
		return p("%s: RouterOS flagged this router (device-mode) — it found the configuration suspicious and limits some features; check it for changes nobody made",
			"%s: RouterOS пометил роутер (device-mode) — конфигурация показалась подозрительной, часть функций ограничена; проверьте, нет ли изменений, которых никто не делал",
			"%s: RouterOS позначив роутер (device-mode) — конфігурація здалася підозрілою, частину функцій обмежено; перевірте, чи немає змін, яких ніхто не робив", who)
	case "metric.exceeded":
		metric := str("metric")
		if strings.HasPrefix(metric, alerts.ListPrefix) { // SPEC M17.6
			return p("%s: %s — at or above %v", "%s: %s — достигнут предел %v", "%s: %s — досягнуто межі %v", who, metricText(lang, metric, x("value")), x("threshold"))
		}
		if _, _, ok := fleet.LinkMetric(metric); ok { // queue 92
			return p("%s: %s — the limit is %v %s, the last %v checks together", "%s: %s — предел %v %s, последних проверок: %v", "%s: %s — межа %v %s, останніх перевірок: %v",
				who, linkText(lang, link(), metric, x("value")), x("threshold"), linkUnit(lang, metric), x("samples"))
		}
		switch { // queue 63, 65
		case metric == "storage":
			return p("%s: %s — under the limit of %v KiB", "%s: %s — меньше предела %v КиБ", "%s: %s — менше межі %v КіБ", who, metricText(lang, metric, x("value")), x("threshold"))
		case metric == "clock":
			return p("%s: %s — more than %v s off", "%s: %s — допускается не больше %v с", "%s: %s — допускається не більше %v с", who, metricText(lang, metric, x("value")), x("threshold"))
		case metric == "bad-blocks":
			return p("%s: %s — above %v %%", "%s: %s — выше %v %%", "%s: %s — вище %v %%", who, metricText(lang, metric, x("value")), x("threshold"))
		case strings.HasPrefix(metric, fleet.PoolPrefix):
			return p("%s: %s — the limit is %v %%, new devices may soon get no address", "%s: %s — предел %v %%, новым устройствам скоро может не хватить адресов", "%s: %s — межа %v %%, новим пристроям невдовзі може не вистачити адрес",
				who, metricText(lang, metric, x("value")), x("threshold"))
		}
		return p("%s: %s — above %v %s for %v samples in a row", "%s: %s — выше %v %s, опросов подряд: %v", "%s: %s — вище %v %s, опитувань поспіль: %v",
			who, metricText(lang, metric, x("value")), x("threshold"), alerts.Unit(metric), x("samples"))
	case "metric.recovered":
		metric := str("metric")
		what := metricText(lang, metric, nil)
		_, _, isLink := fleet.LinkMetric(metric)
		if isLink {
			what = linkText(lang, link(), metric, nil)
		}
		if why, ok := x("reason").(string); ok {
			return p("%s: %s alert cleared: %s", "%s: %s — тревога снята: %s", "%s: %s — тривогу знято: %s", who, what, clearedWhy(lang, why))
		}
		if isLink {
			return p("%s: %s — in order again, the limit is %v %s", "%s: %s — снова в норме, предел %v %s", "%s: %s — знову в нормі, межа %v %s",
				who, linkText(lang, link(), metric, x("value")), x("threshold"), linkUnit(lang, metric))
		}
		if metric == "storage" || metric == "clock" || strings.HasPrefix(metric, fleet.PoolPrefix) {
			return p("%s: %s — in order again", "%s: %s — снова в норме", "%s: %s — знову в нормі", who, metricText(lang, metric, x("value")))
		}
		unit := alerts.Unit(metric)
		if strings.HasPrefix(metric, alerts.ListPrefix) {
			unit = p("entries", "записей", "записів")
		}
		return p("%s: %s — back at or under %v %s", "%s: %s — снова не выше %v %s", "%s: %s — знову не вище %v %s", who, metricText(lang, metric, x("value")), x("threshold"), unit)
	case "certificate.expiring":
		cn := ""
		if c := str("commonName"); c != "" {
			cn = " (" + c + ")"
		}
		if exp, _ := x("expired").(bool); exp {
			return p("%s: certificate %v%s has ended (%v UTC)", "%s: сертификат %v%s закончился (%v UTC)", "%s: сертифікат %v%s закінчився (%v UTC)", who, x("name"), cn, x("expires"))
		}
		return p("%s: certificate %v%s ends in %v day(s), %v UTC", "%s: сертификат %v%s закончится, осталось дней: %v (%v UTC)", "%s: сертифікат %v%s закінчиться, залишилося днів: %v (%v UTC)",
			who, x("name"), cn, x("daysLeft"), x("expires"))
	case "lte.limit":
		if x("stage") == "limit" {
			return p("%s: LTE data this month %v MB has reached the limit of %v MB", "%s: трафик LTE за месяц %v МБ достиг лимита %v МБ", "%s: трафік LTE за місяць %v МБ досяг ліміту %v МБ", who, x("usedMb"), x("limitMb"))
		}
		return p("%s: LTE data this month %v MB is %v%% of the limit of %v MB", "%s: трафик LTE за месяц %v МБ — это %v%% лимита %v МБ", "%s: трафік LTE за місяць %v МБ — це %v%% ліміту %v МБ",
			who, x("usedMb"), x("percent"), x("limitMb"))
	case "bgp.down", "bgp.up", "bgp.reset":
		peer := p("BGP session %v (%v, AS %v)", "сеанс BGP %v (%v, AS %v)", "сеанс BGP %v (%v, AS %v)", x("session"), x("remoteAddress"), x("remoteAs"))
		switch ev.Type {
		case "bgp.down":
			return p("%s: %s is down", "%s: %s оборвался", "%s: %s обірвався", who, peer)
		case "bgp.up":
			return p("%s: %s is established", "%s: %s установлен", "%s: %s встановлено", who, peer)
		}
		return p("%s: %s was reset (up %v again)", "%s: %s перезапускался (снова работает %v)", "%s: %s перезапускався (знову працює %v)", who, peer, x("uptime"))
	case "log.rule":
		return p("%s: log rule %q — %v lines within %v min; last: %v", "%s: правило журнала %q — строк: %v за %v мин; последняя: %v", "%s: правило журналу %q — рядків: %v за %v хв; останній: %v",
			who, x("rule"), x("lines"), x("minutes"), x("last"))
	case "port.speed":
		return p("%s: %s runs at %v now (was %v)", "%s: %s теперь работает на %v (было %v)", "%s: %s тепер працює на %v (було %v)", who, link(), x("to"), x("from"))
	case "port.down", "port.up": // queue 90
		port := iface("port %v", "порт %v", "порт %v")
		gone, _ := x("gone").(bool)
		off, _ := x("disabled").(bool)
		switch {
		case ev.Type == "port.up":
			return p("%s: %s is up", "%s: %s снова работает", "%s: %s знову працює", who, port)
		case gone:
			return p("%s: %s is no longer on the router", "%s: %s — на роутере его больше нет", "%s: %s — на роутері його більше немає", who, port)
		case off:
			return p("%s: %s is switched off on the router", "%s: %s выключен на роутере", "%s: %s вимкнено на роутері", who, port)
		}
		return p("%s: %s is down", "%s: %s не работает", "%s: %s не працює", who, port)
	case "tunnel.down", "tunnel.up": // queue 66
		name := p("tunnel %v (%v, %v)", "туннель %v (%v, %v)", "тунель %v (%v, %v)", x("tunnel"), tunnelKind(str("kind")), x("detail"))
		if ev.Type == "tunnel.up" {
			return p("%s: %s is up", "%s: %s снова работает", "%s: %s знову працює", who, name)
		}
		return p("%s: %s is down", "%s: %s не работает", "%s: %s не працює", who, name)
	case "uplink.silent":
		return p("%s: %s runs, but nothing answers through it (pinged %v)", "%s: %s работает, но через него никто не отвечает (пинг %v)", "%s: %s працює, але через нього ніхто не відповідає (пінг %v)", who, link(), x("target"))
	case "uplink.answers":
		return p("%s: %s answers again (%v)", "%s: %s снова отвечает (%v)", "%s: %s знову відповідає (%v)", who, link(), x("target"))
	case "uplink.down", "uplink.up", "uplink.address":
		addrs := func(k string) string {
			if s := list(k); s != "" {
				return s
			}
			return p("no address", "без адреса", "без адреси")
		}
		switch ev.Type {
		case "uplink.down":
			return p("%s: %s is down", "%s: %s не работает", "%s: %s не працює", who, link())
		case "uplink.up":
			return p("%s: %s is up (%s)", "%s: %s снова работает (%s)", "%s: %s знову працює (%s)", who, link(), addrs("addresses"))
		}
		return p("%s: %s has another address: %s (was %s)", "%s: %s — другой адрес: %s (был %s)", "%s: %s — інша адреса: %s (була %s)", who, link(), addrs("addresses"), addrs("previousAddresses"))
	case "address.second":
		return p("%s: the first address does not answer (%v); polled at its second address %v now", "%s: первый адрес не отвечает (%v); опрос идёт по второму, %v", "%s: перша адреса не відповідає (%v); опитування йде за другою, %v",
			who, x("error"), x("address"))
	case "address.first":
		return p("%s: the first address answers again; polled there", "%s: первый адрес снова отвечает; опрос идёт по нему", "%s: перша адреса знову відповідає; опитування йде за нею", who)
	case "address.second-down":
		return p("%s: the second address %v does not answer as this router: %v", "%s: второй адрес %v не отвечает как этот роутер: %v", "%s: друга адреса %v не відповідає як цей роутер: %v", who, x("address"), x("error"))
	case "address.second-up":
		return p("%s: the second address %v answers again", "%s: второй адрес %v снова отвечает", "%s: друга адреса %v знову відповідає", who, x("address"))
	case "backup.complete":
		if stored, _ := x("stored").(bool); !stored {
			return p("%s: configuration backed up (unchanged since the last backup)", "%s: резервная копия сделана (без изменений с прошлой)", "%s: резервну копію зроблено (без змін від попередньої)", who)
		}
		return p("%s: configuration backed up", "%s: резервная копия сделана", "%s: резервну копію зроблено", who)
	case "backup.failed":
		return p("%s: backup failed: %v", "%s: резервная копия не удалась: %v", "%s: резервна копія не вдалася: %v", who, x("error"))
	case "backup.changed":
		return p("%s: the configuration changed since the backup of %v UTC: %v line(s) added, %v removed", "%s: конфигурация изменилась с копии от %v UTC, строк добавлено: %v, убрано: %v",
			"%s: конфігурація змінилася від копії %v UTC, рядків додано: %v, прибрано: %v", who, x("since"), x("added"), x("removed")) + changedBy(lang, ev.Data)
	case "config.notable": // queue 165
		s := p("%s: a change that matters for its protection: %s", "%s: изменение, важное для защиты: %s", "%s: зміна, важлива для захисту: %s", who, notableText(lang, ev.Data))
		if _, ok := ev.Data["changedBy"]; ok {
			s += changedBy(lang, ev.Data)
		}
		return s
	case "mayak.copy-failed":
		return p("The nightly copy of Mayak's own database failed: %v", "Ночная копия базы самого Маяка не удалась: %v", "Нічна копія бази самого Маяка не вдалася: %v", x("error"))
	case "scan.found":
		return p("The daily scan found MikroTik devices that are not in Mayak: %v", "Проверка сети нашла MikroTik, которых нет в Маяке: %v", "Перевірка мережі знайшла MikroTik, яких немає в Маяку: %v", x("count")) + foundText(lang, ev.Data)
	case "summary.daily":
		return dailyText(lang, ev.Data)
	case "upgrade.complete":
		return p("Upgrade run #%v by %v %v: %v ok, %v failed, %v held", "Обновление №%v (%v), %v: успешно %v, с ошибкой %v, отложено %v", "Оновлення №%v (%v), %v: успішно %v, з помилкою %v, відкладено %v",
			x("runId"), x("by"), runText(lang, x("status")), x("ok"), x("failed"), x("held"))
	case "routeros.new-version":
		return p("RouterOS %s is out on %s (was %s)", "Вышла RouterOS %s в канале %s (была %s)", "Вийшла RouterOS %s у каналі %s (була %s)", x("version"), x("channel"), x("previous"))
	case "security.patch":
		return p("RouterOS %[1]v has %[2]v security line(s) for branch %[3]v; %[4]v router(s) run an older %[3]v",
			"RouterOS %[1]v: исправлений безопасности для ветки %[3]v — %[2]v; роутеров с более старой %[3]v — %[4]v",
			"RouterOS %[1]v: виправлень безпеки для гілки %[3]v — %[2]v; роутерів зі старішою %[3]v — %[4]v", x("version"), x("lines"), x("branch"), x("routers"))
	case "cve.new":
		sev := p("not scored yet", "ещё без оценки", "ще без оцінки")
		if s := str("severity"); s != "" {
			sev = fmt.Sprintf("%s %.1f", s, x("score"))
		}
		return p("%s (%s) affects %d router(s) running RouterOS %s", "%s (%s) затрагивает роутеров: %d, RouterOS %s", "%s (%s) стосується роутерів: %d, RouterOS %s", x("id"), sev, x("routers"), list("versions"))
	case "ids.detected":
		if more, ok := ev.Data["more"]; ok { // audit D17: no address
			return p("%v more address(es) failed to log in too often within the hour, not confirmed (a flood of forged syslog messages?); %v of them are not listed",
				"Ещё адресов с частыми неудачными входами за час: %v, не подтверждены (поддельные сообщения syslog?); из них не попало в список: %v",
				"Ще адрес із частими невдалими входами за годину: %v, не підтверджені (підроблені повідомлення syslog?); з них не потрапило до списку: %v", more, x("notListed"))
		}
		return p("%s failed to log in %v times on %v router(s) via %s", "%s: неудачных входов на роутеры — %v, роутеров — %v, через %s", "%s: невдалих входів на роутери — %v, роутерів — %v, через %s",
			from(), x("failures"), x("routers"), list("vias"))
	case "log.silent": // queue 163
		return p("%s stopped sending its log: the last line came at %v UTC", "%s перестал присылать журнал: последняя строка — %v UTC", "%s перестав надсилати журнал: останній рядок — %v UTC", who, x("since"))
	case "log.heard":
		return p("%s sends its log again (silent since %v UTC)", "%s снова присылает журнал (молчал с %v UTC)", "%s знову надсилає журнал (мовчав з %v UTC)", who, x("since"))
	case "vpn.failed": // queue 164
		s := p("%s refused %v VPN logins within 15 min", "%s: отказов во входе в VPN за 15 мин — %v", "%s: відмов у вході до VPN за 15 хв — %v", who, x("failures"))
		if str("ip") != "" {
			s += p(", all from %s", ", все с адреса %s", ", усі з адреси %s", from())
		}
		if fmt.Sprint(x("names")) == "1" {
			return s + p("; one account: perhaps an old password saved on somebody's device", "; учётная запись одна: возможно, на чьём-то устройстве сохранён старый пароль", "; обліковий запис один: можливо, на чиємусь пристрої збережено старий пароль")
		}
		return s + p("; different accounts tried: %v", "; разных учётных записей: %v", "; різних облікових записів: %v", x("names"))
	case "auth.failed":
		names, unknown := list("accounts"), fmt.Sprint(x("unknownNames"))
		some := unknown != "0" && unknown != "<nil>"
		tail := ""
		switch {
		case names != "" && some:
			tail = p("; accounts: %s and %s unknown name(s)", "; учётные записи: %s, неизвестных имён: %s", "; облікові записи: %s, невідомих імен: %s", names, unknown)
		case names != "":
			tail = p("; accounts: %s", "; учётные записи: %s", "; облікові записи: %s", names)
		case some:
			tail = p("; %s unknown name(s)", "; неизвестных имён: %s", "; невідомих імен: %s", unknown)
		}
		return p("Sign-in to Mayak failed %v times in 15 min from %s%s", "Неудачных входов в Маяк за 15 мин: %v, с адреса %s%s", "Невдалих входів у Маяк за 15 хв: %v, з адреси %s%s", x("failures"), from(), tail)
	case "ids.paused":
		if limit, ok := ev.Data["limit"]; ok && !english(lang) {
			s := p("", "Автоблокировка остановлена: новых блокировок за час больше %v, наблюдение снова в режиме audit", "Автоблокування зупинено: нових блокувань за годину більше %v, спостереження знову в режимі audit", limit)
			if back := str("back"); back != "" {
				return s + p("", "; auto вернётся само в %s", "; auto повернеться саме о %s", back)
			}
			return s + p("", "; проверьте список, прежде чем снова включать auto", "; перевірте список, перш ніж знову вмикати auto")
		}
		return p("Login-attack blocking paused: %s", "Автоблокировка остановлена: %s", "Автоблокування зупинено: %s", str("reason"))
	case "ids.resumed":
		if n, ok := ev.Data["blocked"]; ok && !english(lang) {
			return p("", "Автоблокировка снова включена после остановки; заблокировано из подтверждённых за это время адресов: %v из %v", "Автоблокування знову ввімкнено після зупинки; заблоковано з підтверджених за цей час адрес: %v із %v", n, x("confirmed"))
		}
		return p("Login-attack blocking: %s", "Автоблокировка: %s", "Автоблокування: %s", str("detail"))
	case "heartbeat":
		return p("Mayak is running: %v of %v devices polled lately", "Маяк работает: недавно опрошено %v из %v", "Маяк працює: нещодавно опитано %v з %v", x("polled"), x("devices"))
	case "test":
		return p("Test from Mayak: this webhook works", "Проверка от Маяка: вебхук работает", "Перевірка від Маяка: вебхук працює")
	}
	return ev.Type
}

// statusText: a device's status in words; in English as the API names it.
func statusText(lang string, v any) string {
	s := fmt.Sprint(v)
	switch s {
	case "offline":
		return say(lang, s, "не отвечает", "не відповідає")
	case "not-accessible":
		return say(lang, s, "недоступен для чтения", "недоступний для читання")
	case "auth-failed":
		return say(lang, s, "отказ во входе", "відмова у вході")
	case "key-changed":
		return say(lang, s, "ключ роутера изменился", "ключ роутера змінився")
	case "other-device":
		return say(lang, s, "по адресу другое устройство", "за адресою інший пристрій")
	case "credentials-unreadable":
		return say(lang, s, "пароль в Маяке не читается", "пароль у Маяку не читається")
	}
	return s
}

// runText: how a run ended.
func runText(lang string, v any) string {
	s := fmt.Sprint(v)
	switch s {
	case "done":
		return say(lang, s, "завершено", "завершено")
	case "stopped":
		return say(lang, s, "остановлено", "зупинено")
	case "cancelled":
		return say(lang, s, "отменено", "скасовано")
	case "interrupted":
		return say(lang, s, "прервано", "перервано")
	}
	return s
}

// linkText: what an uplink's alert is about, "uplink ether1 (WAN1): packet
// loss 23.3 %"; v nil: without the number.
func linkText(lang, link, metric string, v any) string {
	name, _, _ := fleet.LinkMetric(metric)
	what := map[string][3]string{
		"uplink-loss":   {"packet loss", "потери", "втрати"},
		"uplink-rtt":    {"delay", "задержка", "затримка"},
		"uplink-jitter": {"jitter", "разброс задержки", "розкид затримки"},
	}[name]
	s := link + ": " + say(lang, what[0], what[1], what[2])
	if f, ok := v.(float64); ok {
		s += " " + strconv.FormatFloat(f, 'f', -1, 64) + " " + linkUnit(lang, metric)
	}
	return s
}

func linkUnit(lang, metric string) string {
	if u := alerts.Unit(metric); u != "ms" {
		return u
	}
	return say(lang, "ms", "мс", "мс")
}

// clearedWhy: the reasons alerts.Watcher ends an alert for by itself.
func clearedWhy(lang, why string) string {
	if v, ok := cleared[why]; ok {
		return say(lang, why, v[0], v[1])
	}
	return why
}

var cleared = map[string][2]string{
	"the threshold was switched off":               {"порог выключен", "поріг вимкнено"},
	"no DHCP server uses the pool any more":        {"пулом больше не пользуется ни один DHCP-сервер", "пулом більше не користується жоден DHCP-сервер"},
	"the list is no longer counted":                {"список больше не считается", "список більше не рахується"},
	"the interface is gone":                        {"интерфейса на роутере больше нет", "інтерфейсу на роутері більше немає"},
	"the interface is no uplink any more":          {"интерфейс больше не считается каналом провайдера", "інтерфейс більше не вважається каналом провайдера"},
	"the interface was switched off on the router": {"интерфейс выключили на роутере", "інтерфейс вимкнули на роутері"},
	"the uplinks are not pinged any more":          {"каналы больше не проверяются пингом", "канали більше не перевіряються пінгом"},
	"not measured for an hour":                     {"час нет измерений", "годину немає вимірювань"},
}

// metricText: alerts.Describe in the language.
func metricText(lang, metric string, v any) string {
	if english(lang) {
		return alerts.Describe(metric, v)
	}
	if name, ok := strings.CutPrefix(metric, alerts.ListPrefix); ok {
		if f, ok := v.(float64); ok {
			return say(lang, "", "список адресов %s, записей: %.0f", "список адрес %s, записів: %.0f", name, f)
		}
		return say(lang, "", "список адресов %s", "список адрес %s", name)
	}
	f, known := v.(float64)
	if name, ok := strings.CutPrefix(metric, fleet.PoolPrefix); ok {
		if known {
			return say(lang, "", "пул DHCP %s занят на %.0f %%", "пул DHCP %s зайнято на %.0f %%", name, f)
		}
		return say(lang, "", "пул DHCP %s", "пул DHCP %s", name)
	}
	switch metric {
	case "storage":
		if known {
			return say(lang, "", "свободно флеш-памяти %.0f КиБ", "вільно флеш-пам'яті %.0f КіБ", f)
		}
		return say(lang, "", "свободная флеш-память", "вільна флеш-пам'ять")
	case "bad-blocks":
		if known {
			return say(lang, "", "плохих блоков флеш-памяти %v %%", "поганих блоків флеш-пам'яті %v %%", f)
		}
		return say(lang, "", "плохие блоки флеш-памяти", "погані блоки флеш-пам'яті")
	case "clock":
		switch {
		case !known:
			return say(lang, "", "часы роутера", "годинник роутера")
		case f < 0:
			return say(lang, "", "часы отстают на %.0f с", "годинник відстає на %.0f с", -f)
		}
		return say(lang, "", "часы спешат на %.0f с", "годинник поспішає на %.0f с", f)
	}
	return strings.Replace(alerts.Describe(metric, v), "Temperature", say(lang, "", "температура", "температура"), 1)
}

func tunnelKind(k string) string {
	if k == "ipsec" {
		return "IPsec"
	}
	return "WireGuard"
}

// units: a span ("5 d 3 h") in the language.
func units(lang, s string) string {
	if english(lang) {
		return s
	}
	return strings.NewReplacer(" min", say(lang, "", " мин", " хв"), " d", " д", " h", say(lang, "", " ч", " год")).Replace(s)
}

// heldFor: what a text gets when it was held back that long.
func heldFor(lang string, d time.Duration) string {
	if english(lang) {
		return fmt.Sprintf(" (for %s)", d)
	}
	return say(lang, "", " (уже %s)", " (уже %s)", units(lang, span(d)))
}

// title: the event's name for people - the head of an ntfy or a Discord
// message.
func title(lang, event string) string {
	if event == "test" {
		return say(lang, "Test", "Проверка", "Перевірка")
	}
	if t, ok := titles[event]; ok && !english(lang) {
		return say(lang, "", t[0], t[1])
	}
	for _, e := range Events {
		if e.Name == event {
			return e.Title
		}
	}
	return event
}

// titles in Russian and Ukrainian, short: a phone shows one line.
var titles = map[string][2]string{
	"device.offline":        {"Роутер не отвечает", "Роутер не відповідає"},
	"device.not-accessible": {"Роутер отвечает, но не читается", "Роутер відповідає, але не читається"},
	"device.still-offline":  {"Роутер всё ещё не на связи", "Роутер досі не на зв'язку"},
	"device.online":         {"Роутер снова на связи", "Роутер знову на зв'язку"},
	"device.rebooted":       {"Роутер перезагрузился", "Роутер перезавантажився"},
	"device.upgraded":       {"Другая версия RouterOS", "Інша версія RouterOS"},
	"device.resumed":        {"Пауза закончилась", "Пауза закінчилася"},
	"backup.complete":       {"Резервная копия сделана", "Резервну копію зроблено"},
	"backup.failed":         {"Резервная копия не удалась", "Резервна копія не вдалася"},
	"backup.changed":        {"Конфигурация изменилась", "Конфігурація змінилася"},
	"config.notable":        {"Важное изменение настроек", "Важлива зміна налаштувань"},
	"upgrade.complete":      {"Обновление закончилось", "Оновлення закінчилося"},
	"routeros.new-version":  {"Новая RouterOS", "Нова RouterOS"},
	"security.patch":        {"Исправления безопасности RouterOS", "Виправлення безпеки RouterOS"},
	"cve.new":               {"Новая уязвимость RouterOS", "Нова вразливість RouterOS"},
	"ids.detected":          {"Подбор пароля к роутерам", "Підбір пароля до роутерів"},
	"auth.failed":           {"Неудачные входы в Маяк", "Невдалі входи в Маяк"},
	"ids.paused":            {"Автоблокировка остановлена", "Автоблокування зупинено"},
	"ids.resumed":           {"Автоблокировка снова включена", "Автоблокування знову ввімкнено"},
	"tunnel.down":           {"Туннель не работает", "Тунель не працює"},
	"tunnel.up":             {"Туннель снова работает", "Тунель знову працює"},
	"port.down":             {"Порт не работает", "Порт не працює"},
	"port.up":               {"Порт снова работает", "Порт знову працює"},
	"metric.exceeded":       {"Выше порога", "Вище порога"},
	"metric.recovered":      {"Снова в норме", "Знову в нормі"},
	"device.flagged":        {"RouterOS пометил роутер", "RouterOS позначив роутер"},
	"certificate.expiring":  {"Сертификат заканчивается", "Сертифікат закінчується"},
	"lte.limit":             {"Лимит LTE", "Ліміт LTE"},
	"bgp.down":              {"Сеанс BGP оборвался", "Сеанс BGP обірвався"},
	"bgp.up":                {"Сеанс BGP установлен", "Сеанс BGP встановлено"},
	"bgp.reset":             {"Сеанс BGP перезапускался", "Сеанс BGP перезапускався"},
	"uplink.down":           {"Внешний канал не работает", "Зовнішній канал не працює"},
	"uplink.up":             {"Внешний канал снова работает", "Зовнішній канал знову працює"},
	"uplink.address":        {"У канала другой адрес", "У каналу інша адреса"},
	"port.speed":            {"Скорость канала изменилась", "Швидкість каналу змінилася"},
	"uplink.silent":         {"Провайдер не отвечает", "Провайдер не відповідає"},
	"uplink.answers":        {"Провайдер снова отвечает", "Провайдер знову відповідає"},
	"address.second":        {"Опрос по второму адресу", "Опитування за другою адресою"},
	"address.first":         {"Опрос снова по первому адресу", "Опитування знову за першою адресою"},
	"address.second-down":   {"Второй адрес не отвечает", "Друга адреса не відповідає"},
	"address.second-up":     {"Второй адрес снова отвечает", "Друга адреса знову відповідає"},
	"log.rule":              {"Сработало правило журнала", "Спрацювало правило журналу"},
	"mayak.copy-failed":     {"Копия базы Маяка не удалась", "Копія бази Маяка не вдалася"},
	"log.silent":            {"Роутер перестал слать журнал", "Роутер перестав слати журнал"},
	"log.heard":             {"Журнал роутера снова приходит", "Журнал роутера знову надходить"},
	"vpn.failed":            {"Отказы во входе в VPN", "Відмови у вході до VPN"},
	"scan.found":            {"Новый MikroTik в сети", "Новий MikroTik у мережі"},
	"summary.daily":         {"Утренняя сводка", "Ранкове зведення"},
	"heartbeat":             {"Маяк работает", "Маяк працює"},
}
