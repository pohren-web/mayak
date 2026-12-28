// The RouterOS commands that send a router's log to this server (SPEC M8.5,
// queue 84). Only text: an admin reads it and pastes it into the router.
// No imports, so that the CHR test runs exactly what the page shows.

// UDP, for the Logs page: a new action and four rules.
export function udpCommands(server, port) {
  return [
    `/system logging action add name=mayak target=remote remote=${server} remote-port=${port} remote-log-format=syslog add-topics-string=yes`,
    ...['info', 'warning', 'error', 'critical'].map((x) => `/system logging add action=mayak topics=${x}`),
  ].join('\n');
}

// TCP and CEF, for automatic blocking too. Safe to paste twice and on a
// router that already sends its log here: the action that points here (else
// the one named mayak) is changed, a new one is made only when there is none;
// rules are added only when the action has none switched on. Looks at every
// entry itself: `find where action="…"` finds all rules when the action does
// not exist (RouterOS 7.25.3, lab_find_test.go).
export function cefCommands(server, port) {
  return `{
:local to "${server}"
:local port "${port}"
:local id ""
:local named ""
:foreach i in=[/system logging action find] do={
  :local a [/system logging action get $i]
  :if (($a->"target") = "remote") do={
    :if ([:tostr ($a->"remote")] = $to && [:tostr ($a->"remote-port")] = $port) do={ :set id $i }
    :if (($a->"name") = "mayak") do={ :set named $i }
  }
}
:if ([:len $id] = 0) do={ :set id $named }
:if ([:len $id] = 0) do={ :set id [/system logging action add name=mayak target=remote remote=$to] }
/system logging action set $id remote=$to remote-port=[:tonum $port] remote-protocol=tcp remote-log-format=cef
:local act [/system logging action get $id name]
:local topics ""
:foreach i in=[/system logging find] do={
  :local r [/system logging get $i]
  :if ([:tostr ($r->"action")] = $act && [:tostr ($r->"disabled")] != "true") do={ :set topics ($topics . " " . [:tostr ($r->"topics")]) }
}
:if ([:len $topics] = 0) do={
  :foreach x in={"info"; "warning"; "error"; "critical"} do={ /system logging add action=$act topics=$x }
  :set topics " info warning error critical"
}
:put ("Mayak: action " . $act . " sends to " . $to . ":" . $port . " over TCP in CEF, topics:" . $topics)
}`;
}

// What cefCommands would change on a router, told by the router itself and
// changing nothing (queue 129): the same choice of the action, then every
// difference on a line of its own. An account that only reads is enough.
export function cefLook(server, port) {
  return `{
:local to "${server}"
:local port "${port}"
:local id ""
:local named ""
:foreach i in=[/system logging action find] do={
  :local a [/system logging action get $i]
  :if (($a->"target") = "remote") do={
    :if ([:tostr ($a->"remote")] = $to && [:tostr ($a->"remote-port")] = $port) do={ :set id $i }
    :if (($a->"name") = "mayak") do={ :set named $i }
  }
}
:if ([:len $id] = 0) do={ :set id $named }
:local n 0
:if ([:len $id] = 0) do={
  :put ("+ action mayak: remote=" . $to . " remote-port=" . $port . " remote-protocol=tcp remote-log-format=cef")
  :foreach x in={"info"; "warning"; "error"; "critical"} do={ :put ("+ rule topics=" . $x . " action=mayak") }
  :set n 5
} else={
  :local a [/system logging action get $id]
  :local act ($a->"name")
  :foreach k,v in={"remote"=$to; "remote-port"=$port; "remote-protocol"="tcp"; "remote-log-format"="cef"} do={
    :local was [:tostr ($a->$k)]
    :if ($was != $v) do={ :put ("~ action " . $act . ": " . $k . " " . $was . " -> " . $v); :set n ($n + 1) }
  }
  :local rules 0
  :foreach i in=[/system logging find] do={
    :local r [/system logging get $i]
    :if ([:tostr ($r->"action")] = $act && [:tostr ($r->"disabled")] != "true") do={ :set rules ($rules + 1) }
  }
  :if ($rules = 0) do={
    :foreach x in={"info"; "warning"; "error"; "critical"} do={ :put ("+ rule topics=" . $x . " action=" . $act) }
    :set n ($n + 4)
  } else={ :put ("= " . $rules . " rule(s) of action " . $act . " stay as they are") }
}
:if ($n = 0) do={ :put "Mayak: nothing to change" } else={ :put ("Mayak: " . $n . " change(s), none made yet") }
}`;
}
