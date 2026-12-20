package yara

import (
	"crypto/md5"  //nolint:gosec // YARA's hash module names MD5
	"crypto/sha1" //nolint:gosec // YARA's hash module names SHA-1
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"hash/crc32"
)

// hashFunc registers a digest over (offset, size) and over a string. The
// result is the lower-case hex text YARA compares against.
func hashFunc(funcs map[string][]*yfunc, name string, mk func() hash.Hash) {
	funcs[name] = []*yfunc{
		{args: []ytype{tInt, tInt}, ret: tStr, call: func(c *yctx, a []yval) yval {
			return c.streamed(name, a[0].i, a[1].i, func() (func([]byte), func() yval) {
				h := mk()

				return func(b []byte) { h.Write(b) }, func() yval { return vstr(hex.EncodeToString(h.Sum(nil))) }
			})
		}},
		{args: []ytype{tStr}, ret: tStr, call: func(_ *yctx, a []yval) yval {
			h := mk()
			h.Write([]byte(a[0].s))

			return vstr(hex.EncodeToString(h.Sum(nil)))
		}},
	}
}

func init() {
	funcs := map[string][]*yfunc{}

	hashFunc(funcs, "md5", md5.New)
	hashFunc(funcs, "sha1", sha1.New)
	hashFunc(funcs, "sha256", sha256.New)

	funcs["crc32"] = []*yfunc{
		{args: []ytype{tInt, tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
			return c.streamed("crc32", a[0].i, a[1].i, func() (func([]byte), func() yval) {
				var sum uint32

				return func(b []byte) { sum = crc32.Update(sum, crc32.IEEETable, b) }, func() yval { return vint(int64(sum)) }
			})
		}},
		{args: []ytype{tStr}, ret: tInt, call: func(_ *yctx, a []yval) yval {
			return vint(int64(crc32.ChecksumIEEE([]byte(a[0].s))))
		}},
	}

	funcs["checksum32"] = []*yfunc{
		{args: []ytype{tInt, tInt}, ret: tInt, call: func(c *yctx, a []yval) yval {
			return c.streamed("checksum32", a[0].i, a[1].i, func() (func([]byte), func() yval) {
				var sum uint32

				return func(b []byte) {
					for _, x := range b {
						sum += uint32(x)
					}
				}, func() yval { return vint(int64(sum)) }
			})
		}},
		{args: []ytype{tStr}, ret: tInt, call: func(_ *yctx, a []yval) yval {
			var sum uint32

			for _, x := range []byte(a[0].s) {
				sum += uint32(x)
			}

			return vint(int64(sum))
		}},
	}

	registerModule(&ymodule{
		name:  "hash",
		funcs: funcs,
	})
}
