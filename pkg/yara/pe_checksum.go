package yara

// peChecksumFuncs is calculate_checksum(): the checksum a loader would store,
// computed over the whole file with the CheckSum field read as zero.
func peChecksumFuncs() []*yfunc {
	return []*yfunc{{ret: tInt, call: func(c *yctx, _ []yval) yval {
		pi := peOf(c)
		if c.size < 0 {
			return vundef
		}

		var (
			sum, word uint64
			pos       int64
		)

		add := func() {
			if at := pos - (pos-1)&3 - 1; at != pi.checksumOff {
				sum += word
			}

			if sum > 0xffffffff {
				sum = sum&0xffffffff + sum>>32
			}

			word = 0
		}

		st := c.stream(0, c.size, func(b []byte) {
			for _, x := range b {
				word |= uint64(x) << (8 * (pos & 3))

				if pos++; pos&3 == 0 {
					add()
				}
			}
		})

		switch st {
		case yUndef:
			return vundef
		case yUnk:
			return vunk
		}

		if pos&3 != 0 {
			add()
		}

		sum = sum&0xffff + sum>>16
		sum += sum >> 16
		sum &= 0xffff

		return vint(int64(sum) + c.size)
	}}}
}
