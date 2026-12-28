package syslog

import (
	"regexp"
	"strings"
)

// RouterOS writes the command of a change into its log, with the whole text
// of a script or a scheduler entry (write-path audit A8, measured on a CHR
// 7.24.4, test/chr/script-log.test.js); a password= or secret= it leaves out
// itself. A script may hold a password, and the log is read by viewers: the
// text is not kept.
//
//	new script added by ssh-cmd:mayak-rw@10.0.2.2 (*1 = /system script add name=x policy="" source=":local p \"secret\"")
var (
	scriptChange = regexp.MustCompile(`/system[ /](?:script|scheduler) (?:add|set)\b`)
	scriptText   = regexp.MustCompile(`\b(source|on-event)=(?:"(?:[^"\\]|\\.)*(?:"|$)|[^\s){"\[][^\s)]*)`)
)

const hiddenText = "[not kept]"

func hideScripts(message string) string {
	at := scriptChange.FindStringIndex(message)
	if at == nil {
		return message
	}
	head, tail := message[:at[1]], message[at[1]:]
	// a text cut or written in a way not known here: nothing after it is kept
	out := scriptText.ReplaceAllString(tail, "$1="+hiddenText)
	for _, k := range []string{"source=", "on-event="} {
		for i := 0; ; {
			j := strings.Index(out[i:], k)
			if j < 0 {
				break
			}
			i += j + len(k)
			if !strings.HasPrefix(out[i:], hiddenText) {
				return head + out[:i] + hiddenText
			}
		}
	}
	return head + out
}
