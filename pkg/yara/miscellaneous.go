package yara

import (
	"log/slog"
	"strconv"
	"strings"
	"time"
)

// consoleMax bounds what one console.log call writes to the log.
const consoleMax = 512

func init() {
	registerModule(&ymodule{
		name: "string",
		funcs: map[string][]*yfunc{
			"length": {{args: []ytype{tStr}, ret: tInt, call: func(_ *yctx, a []yval) yval { return vint(int64(len(a[0].s))) }}},
			"to_int": {
				{args: []ytype{tStr}, ret: tInt, call: func(_ *yctx, a []yval) yval { return parseInt(a[0].s, 10) }},
				{args: []ytype{tStr, tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval { return parseInt(a[0].s, int(a[1].i)) }},
			},
		},
	})

	registerModule(&ymodule{
		name: "time",
		funcs: map[string][]*yfunc{
			"now": {{args: nil, ret: tInt, call: func(*yctx, []yval) yval { return vint(time.Now().Unix()) }}},
		},
	})

	// console writes to the log at debug level and is true, so a rule can
	// carry it in a condition without changing its result.
	logIt := func(parts ...string) yval {
		msg := strings.Join(parts, "")
		if len(msg) > consoleMax {
			msg = msg[:consoleMax]
		}

		slog.Debug("YARA console", "message", msg)

		return vint(1)
	}

	registerModule(&ymodule{
		name: "console",
		funcs: map[string][]*yfunc{
			"log": {
				{args: []ytype{tStr}, ret: tInt, call: func(_ *yctx, a []yval) yval { return logIt(a[0].s) }},
				{args: []ytype{tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval { return logIt(strconv.FormatInt(a[0].i, 10)) }},
				{args: []ytype{tFloat}, ret: tInt, call: func(_ *yctx, a []yval) yval {
					return logIt(strconv.FormatFloat(a[0].f, 'g', -1, 64))
				}},
				{args: []ytype{tStr, tStr}, ret: tInt, call: func(_ *yctx, a []yval) yval { return logIt(a[0].s, a[1].s) }},
				{args: []ytype{tStr, tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval {
					return logIt(a[0].s, strconv.FormatInt(a[1].i, 10))
				}},
			},
			"hex": {
				{args: []ytype{tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval { return logIt("0x" + strconv.FormatInt(a[0].i, 16)) }},
				{args: []ytype{tStr, tInt}, ret: tInt, call: func(_ *yctx, a []yval) yval {
					return logIt(a[0].s, "0x"+strconv.FormatInt(a[1].i, 16))
				}},
			},
		},
	})
}

// parseInt reads a number in the given base; an unreadable one is undefined.
func parseInt(s string, base int) yval {
	if base != 0 && (base < 2 || base > 36) {
		return vundef
	}

	n, err := strconv.ParseInt(s, base, 64)
	if err != nil {
		return vundef
	}

	return vint(n)
}
