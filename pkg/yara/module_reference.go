package yara

import "log/slog"

// loopRef is a loop variable in a condition: a plain value, or a module object
// whose fields the rule may go on to name.
func (p *yparser) loopRef(v yloopVar) yexpr {
	slot := v.slot

	switch v.typ {
	case tStruct, tArr, tDict:
		e := yexpr{typ: v.typ, sch: v.sch,
			obj: func(c *yctx) *yobj { return c.loop[slot].o },
			fn:  func(*yctx) yval { return vundef }}

		return p.access(e, v.mod, v.prefix)
	}

	return plain(func(c *yctx) yval { return c.loop[slot].v }, v.typ)
}

// moduleRef parses the rest of a reference to an imported module.
func (p *yparser) moduleRef(m *ymodule) yexpr {
	root := yexpr{typ: tStruct, sch: m.schema,
		obj: func(c *yctx) *yobj { return c.module(m) },
		fn:  func(*yctx) yval { return vundef }}

	if !p.isPunct(".") {
		p.unsupported("module")
	}

	return p.access(root, m, "")
}

// leaf turns the object at obj into a term: a scalar value, or a container.
func leaf(obj func(*yctx) *yobj, sch *ysch) yexpr {
	switch sch.t {
	case tStruct, tArr, tDict:
		return yexpr{typ: sch.t, sch: sch, obj: obj, fn: func(*yctx) yval { return vundef }}
	}

	return plain(func(c *yctx) yval {
		o := obj(c)
		if o == nil {
			return vundef
		}

		return o.v
	}, sch.t)
}

// access follows ".field", "[index]" and ".function(args)" from a struct,
// array or dictionary term. prefix is the dotted path walked so far, which
// names the module's constants and functions.
func (p *yparser) access(e yexpr, m *ymodule, prefix string) yexpr {
	for {
		p.grow()

		switch {
		case p.isPunct(".") && e.typ == tStruct:
			p.lx.next()

			n := p.lx.next()
			if n.kind != ytIdent {
				p.fail("field name expected after \".\"")
			}

			if kid := e.sch.kids[n.text]; kid != nil {
				parent, name := e.obj, n.text

				e = leaf(func(c *yctx) *yobj {
					o := parent(c)
					if o == nil || o == unkObj {
						return o
					}

					return o.kids[name]
				}, kid)

				prefix += n.text + "."
				e.mod, e.prefix = m, prefix

				continue
			}

			if m != nil {
				if v, ok := m.consts[prefix+n.text]; ok {
					return constant(v)
				}

				if f, ok := m.floats[prefix+n.text]; ok {
					v := vflt(f)

					return plain(func(*yctx) yval { return v }, tFloat)
				}

				if fs := m.funcs[prefix+n.text]; fs != nil {
					return p.call(fs, m, e.obj)
				}
			}

			p.unsupported("module field")

		case p.isPunct("[") && (e.typ == tArr || e.typ == tDict):
			p.lx.next()

			idx := p.expr()

			p.expect("]")

			parent, elem := e.obj, e.sch.elem

			if e.typ == tArr {
				if idx.typ != tInt {
					p.unsupported("type")
				}

				e = leaf(func(c *yctx) *yobj {
					o, i := parent(c), idx.fn(c)
					if o == unkObj || i.st == yUnk && o != nil {
						return unkObj
					}

					if o == nil || i.st != yOK || i.i < 0 || i.i >= int64(len(o.arr)) {
						return nil
					}

					return o.arr[i.i]
				}, elem)
			} else {
				if idx.typ != tStr {
					p.unsupported("type")
				}

				e = leaf(func(c *yctx) *yobj {
					o, k := parent(c), idx.fn(c)
					if o == unkObj || k.st == yUnk && o != nil {
						return unkObj
					}

					if o == nil || k.st != yOK {
						return nil
					}

					return o.kids[k.s]
				}, elem)
			}

			prefix += "[]."
			e.mod, e.prefix = m, prefix

			continue
		}

		return e
	}
}

// call parses "(args)" and picks the overload that fits them. recv gives the
// struct the function was named on, for a function that belongs to one.
func (p *yparser) call(fs []*yfunc, m *ymodule, recv func(*yctx) *yobj) yexpr {
	p.expect("(")

	var args []yexpr

	if !p.isPunct(")") {
		for {
			args = append(args, p.expr())

			if !p.isPunct(",") {
				break
			}

			p.lx.next()
			p.grow()
		}
	}

	p.expect(")")

	var f *yfunc

	for _, cand := range fs {
		if len(cand.args) != len(args) {
			continue
		}

		ok := true

		for i, want := range cand.args {
			if got := args[i].typ; got != want && !(want == tFloat && got == tInt) {
				ok = false
				break
			}
		}

		if ok {
			f = cand
			break
		}
	}

	if f == nil {
		p.unsupported("module function")
	}

	return plain(func(c *yctx) yval {
		// A function of a module that reads a file format is undefined for a file of
		// another format, so it never has to look for the data itself.
		switch c.module(m) {
		case unkObj:
			return vunk
		case nil:
			return vundef
		}

		var self *yobj

		if f.self != nil {
			switch self = recv(c); self {
			case unkObj:
				return vunk
			case nil:
				return vundef
			}
		}

		vals := make([]yval, len(args))

		for i, a := range args {
			v := a.fn(c)
			if v.st != yOK {
				return v
			}

			if f.args[i] == tFloat && a.typ == tInt {
				v = vflt(float64(v.i))
			}

			vals[i] = v
		}

		return callSafely(c, m, f, self, vals)
	}, f.ret)
}

// callSafely runs a module function; a panic on a hostile file makes the answer
// unknown instead of losing the whole scan.
func callSafely(c *yctx, m *ymodule, f *yfunc, self *yobj, vals []yval) (v yval) {
	defer func() {
		if r := recover(); r != nil {
			slog.Debug("YARA module function failed on a file", "module", m.name, "path", c.path, "panic", r)

			v = vunk
		}
	}()

	if f.self != nil {
		return f.self(c, self, vals)
	}

	return f.call(c, vals)
}
