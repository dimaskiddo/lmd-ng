package yara

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // a certificate thumbprint is a SHA-1
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

const (
	peMaxResVisit  = 1 << 20
	peMaxVersion   = 64 << 10
	peMaxVerPairs  = 4096
	peVersionType  = 16
	peMaxCertTable = 1 << 20
	peMaxCerts     = 64
)

// resourceWalk is the state of one walk of the resource tree. The type, name
// and language last read are shared by the whole walk, as in libyara, so an
// entry that sits above the level that sets one sees what an earlier entry left.
type resourceWalk struct {
	pi               *peInfo
	base             int64
	list, vi, viList *yobj
	typ, id, lang    int64
	visits           int
}

// resourceName is a name read from the tree: a string, or nil when the entry
// names itself by number.
type resourceName *string

// name reads the string a resource entry names itself by, as libyara does:
// UTF-16 text of at most 1000 characters that lies in the file.
func (w *resourceWalk) name(key int64) resourceName {
	if key&0x80000000 == 0 {
		return nil
	}

	off := w.base + key&0x7FFFFFFF

	n, ok := w.pi.r.u16(off)
	if !ok || n > 1000 {
		return nil
	}

	raw := ""

	if n > 0 {
		b := w.pi.r.at(off+2, int(2*n))
		if b == nil {
			return nil
		}

		raw = string(b)
	}

	return &raw
}

// directory walks the directory at file offset off.
func (w *resourceWalk) directory(off int64, level int, typS, idS, langS resourceName) {
	r := w.pi.r

	d := r.at(off, 16)
	if d == nil {
		return
	}

	named, ids := le16(d, 12), le16(d, 14)

	if binary.LittleEndian.Uint32(d[0:]) != 0 || named > 32768 || ids > 32768 {
		return
	}

	total := named + ids
	if total > 0 && !w.pi.fits(off+16, total*8) {
		return
	}

	for i := int64(0); i < total; i++ {
		if w.visits++; w.visits > peMaxResVisit || w.visits&63 == 0 && r.c.ctx != nil && r.c.ctx.Err() != nil {
			return
		}

		e := r.at(off+16+8*i, 8)
		if e == nil {
			return
		}

		key, target := le32(e, 0), le32(e, 4)

		// libyara never moves on from an entry with no data, so the rest of the
		// directory is not read.
		if target == 0 {
			return
		}

		switch level {
		case 0:
			w.typ, typS = int64(int32(key)), w.name(key)
		case 1:
			w.id, idS = int64(int32(key)), w.name(key)
		case 2:
			w.lang, langS = int64(int32(key)), w.name(key)
		}

		at := w.base + target&0x7FFFFFFF

		if target&0x80000000 != 0 && level < 2 {
			if r.at(at, 16) != nil {
				w.directory(at, level+1, typS, idS, langS)
			}

			continue
		}

		// An entry flagged as a directory at the last level is read as data.
		de := r.at(at, 16)
		if de == nil {
			continue
		}

		if size := le32(de, 4); size > 0 && size <= 0x3FFFFFFF {
			w.collect(de, typS, idS, langS)
		}
	}
}

// collect records one resource.
func (w *resourceWalk) collect(de []byte, typS, idS, langS resourceName) {
	pi := w.pi

	if len(pi.resources) >= peMaxResources {
		return
	}

	rva := le32(de, 0)

	res := peResource{
		rva: rva, length: le32(de, 4), typ: w.typ, lang: w.lang,
		hasLang: langS == nil && w.lang != -1, offset: pi.rvaToOffset(rva),
	}
	pi.resources = append(pi.resources, res)

	o := newStruct()
	o.setInt("rva", res.rva)

	if res.offset >= 0 {
		o.setInt("offset", res.offset)
	}

	o.setInt("length", res.length)

	// A name is a string or a number, never both; -1 is no number.
	set := func(s resourceName, n int64, str, num string) {
		switch {
		case s != nil:
			o.setStr(str, *s)
		case n != -1:
			o.setInt(num, n)
		}
	}

	set(typS, w.typ, "type_string", "type")
	set(idS, w.id, "name_string", "id")
	set(langS, w.lang, "language_string", "language")

	w.list.add(o)

	if w.typ == peVersionType {
		if b := pi.versionBytes(res.offset); b != nil {
			readVersionInfo(b, w.vi, w.viList)
		}
	}
}

// fits reports whether n bytes at off lie in the file.
func (pi *peInfo) fits(off, n int64) bool {
	if off < 0 || n < 0 {
		return false
	}

	if pi.dataSize >= 0 {
		return off <= pi.dataSize && n <= pi.dataSize-off
	}

	return n == 0 || pi.r.at(off+n-1, 1) != nil
}

// versionBytes reads what follows the start of a version resource, as far as
// the file goes: libyara walks the file, not the size the resource claims.
func (pi *peInfo) versionBytes(off int64) []byte {
	if off < 0 {
		return nil
	}

	want := int64(peMaxVersion)
	if pi.dataSize >= 0 {
		want = min(want, pi.dataSize-off)
	}

	if want <= 0 {
		return nil
	}

	buf := make([]byte, want)

	return buf[:pi.r.c.readPartial(buf, off, int(want))]
}

// readResources walks the resource tree: type, then name or id, then language.
func (pi *peInfo) readResources(root *yobj, rva int64) {
	w := &resourceWalk{pi: pi, list: newArr(), vi: newStruct(), viList: newArr(), typ: -1, id: -1, lang: -1}

	root.setObj("resources", w.list)
	root.setInt("number_of_resources", 0)
	root.setObj("version_info", w.vi)
	root.setObj("version_info_list", w.viList)
	root.setInt("number_of_version_infos", 0)

	defer func() {
		root.setInt("number_of_resources", int64(len(pi.resources)))
		root.setInt("number_of_version_infos", int64(len(w.viList.arr)))
	}()

	w.base = pi.rvaToOffset(rva)
	if rva == 0 || w.base < 0 {
		return
	}

	d := pi.r.at(w.base, 16)
	if d == nil {
		return
	}

	root.setInt("resource_timestamp", le32(d, 4))

	v := newStruct()
	v.setInt("major", le16(d, 8))
	v.setInt("minor", le16(d, 10))
	root.setObj("resource_version", v)

	w.directory(w.base, 0, nil, nil, nil)
}

// wideAt reads the NUL-terminated UTF-16 string at pos as libyara copies it into
// a buffer of limit bytes: the low byte of each character, up to the first one
// whose low byte is zero.
func wideAt(b []byte, pos, limit int) string {
	out := make([]byte, 0, 16)

	for i := pos; i+1 < len(b) && b[i] != 0 && len(out) < limit-1; i += 2 {
		out = append(out, b[i])
	}

	return string(out)
}

// wideTerminated reports whether the UTF-16 string at pos ends inside b, and how
// many characters it has.
func wideTerminated(b []byte, pos int) (int, bool) {
	for n := 0; pos+2*n+1 < len(b); n++ {
		if b[pos+2*n] == 0 && b[pos+2*n+1] == 0 {
			return n, true
		}
	}

	return 0, false
}

// wideIs reports whether the UTF-16 key of the block at pos is exactly s.
func wideIs(b []byte, pos int, s string) bool {
	k := pos + 6
	if pos < 0 || k+2*(len(s)+1) > len(b) {
		return false
	}

	for i := 0; i < len(s); i++ {
		if b[k+2*i] != s[i] || b[k+2*i+1] != 0 {
			return false
		}
	}

	return b[k+2*len(s)] == 0 && b[k+2*len(s)+1] == 0
}

// readVersionInfo collects the strings of a version resource the way libyara
// walks it: past the fixed part, over the VarFileInfo blocks, then through the
// tables of StringFileInfo. b starts at the resource.
func readVersionInfo(b []byte, dict, list *yobj) {
	u16 := func(p int) int { return int(binary.LittleEndian.Uint16(b[p:])) }
	next := func(p, n int) int { return p + (n+3)&^3 }
	fits := func(p int) bool { return p >= 0 && p+6 <= len(b) }

	if !fits(0) || !wideIs(b, 0, "VS_VERSION_INFO") {
		return
	}

	block := next(0, 6+86)

	for fits(block) && wideIs(b, block, "VarFileInfo") && u16(block) != 0 {
		block = next(block, u16(block))
	}

	for pairs := 0; fits(block) && wideIs(b, block, "StringFileInfo") && u16(block) != 0; {
		table := next(block, 6+30)
		block = next(block, u16(block))

		for fits(table) && u16(table) != 0 && table < block {
			klen, ok := wideTerminated(b, table+6)
			if !ok {
				break
			}

			str := next(table, 6+2*(klen+1))
			table = next(table, u16(table))

			for fits(str) && u16(str) != 0 && str < table {
				slen, ok := wideTerminated(b, str+6)
				if !ok {
					break
				}

				val := next(str, 6+2*(slen+1))

				if _, ok := wideTerminated(b, val); ok {
					key, value := wideAt(b, str+6, 64), wideAt(b, val, 256)

					// The value of a string that says it has none is empty.
					if u16(str+2) == 0 {
						value = ""
					}

					if pairs++; pairs > peMaxVerPairs {
						return
					}

					dict.put(key, objStr(value))

					pair := newStruct()
					pair.setStr("key", key)
					pair.setStr("value", value)
					list.add(pair)
				}

				str = next(str, u16(str))
			}
		}
	}
}

var oidShort = map[string]string{
	"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
	"2.5.4.5": "serialNumber", "2.5.4.9": "street", "2.5.4.12": "title", "2.5.4.4": "SN", "2.5.4.42": "GN",
	"1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC",
}

// oneLine writes a distinguished name as OpenSSL's oneline form does: /C=US/O=Name.
func oneLine(raw []byte) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &seq); err != nil {
		return ""
	}

	var sb strings.Builder

	for _, rdn := range seq {
		for _, atv := range rdn {
			name := oidShort[atv.Type.String()]
			if name == "" {
				name = atv.Type.String()
			}

			fmt.Fprintf(&sb, "/%s=%v", name, atv.Value)
		}
	}

	return sb.String()
}

var sigAlgNames = map[x509.SignatureAlgorithm]string{
	x509.MD5WithRSA: "md5WithRSAEncryption", x509.SHA1WithRSA: "sha1WithRSAEncryption",
	x509.SHA256WithRSA: "sha256WithRSAEncryption", x509.SHA384WithRSA: "sha384WithRSAEncryption",
	x509.SHA512WithRSA: "sha512WithRSAEncryption", x509.ECDSAWithSHA1: "ecdsa-with-SHA1",
	x509.ECDSAWithSHA256: "ecdsa-with-SHA256", x509.ECDSAWithSHA384: "ecdsa-with-SHA384",
	x509.ECDSAWithSHA512: "ecdsa-with-SHA512",
}

type pkcs7Signed struct {
	Version int
	Digests asn1.RawValue
	Content asn1.RawValue
	Certs   asn1.RawValue `asn1:"optional,tag:0"`
	CRLs    asn1.RawValue `asn1:"optional,tag:1"`
	Signers asn1.RawValue
}

// peSignature is what the certificate table holds for a signature, read without
// verifying any of it.
type peSignature struct {
	signer    *x509.Certificate
	certs     []*x509.Certificate
	digestAlg string
	digest    string
}

// digestNames are the names OpenSSL gives the digest algorithms of a signature.
var digestNames = map[string]string{
	"1.2.840.113549.2.5":     "md5",
	"1.3.14.3.2.26":          "sha1",
	"2.16.840.1.101.3.4.2.1": "sha256",
	"2.16.840.1.101.3.4.2.2": "sha384",
	"2.16.840.1.101.3.4.2.3": "sha512",
}

// readSignatures lists the signature in the certificate table. Nothing is
// verified, so a file with a signature has no is_signed value: only a file with
// no signature at all is known not to be signed, and a table too big to read
// says nothing either way.
func (pi *peInfo) readSignatures(root *yobj, off, size int64) {
	sigs := newArr()

	root.setObj("signatures", sigs)
	root.setInt("number_of_signatures", 0)

	if off <= 0 || size < 8 {
		root.setInt("is_signed", 0)
		return
	}

	// A table that does not fit in the file is no signature, as in libyara.
	if pi.dataSize >= 0 && (off > pi.dataSize || size > pi.dataSize-off) {
		root.setInt("is_signed", 0)
		return
	}

	if size > peMaxCertTable {
		delete(root.kids, "number_of_signatures")
		return
	}

	sig := pi.readSignature(off, size)
	if sig == nil {
		root.setInt("is_signed", 0)
		return
	}

	o := certObject(sig.signer)
	o.setInt("number_of_certificates", int64(len(sig.certs)))

	if sig.digestAlg != "" {
		o.setStr("digest_alg", sig.digestAlg)
		o.setStr("digest", sig.digest)
	}

	list := newArr()

	for _, cert := range sig.certs {
		list.add(certObject(cert))
	}

	o.setObj("certificates", list)
	sigs.add(o)

	root.setInt("number_of_signatures", 1)
}

// certObject describes one certificate.
func certObject(cert *x509.Certificate) *yobj {
	sum := sha1.Sum(cert.Raw) //nolint:gosec // a thumbprint is a SHA-1

	serial := cert.SerialNumber.Bytes()
	parts := make([]string, len(serial))

	for i, b := range serial {
		parts[i] = fmt.Sprintf("%02x", b)
	}

	alg := sigAlgNames[cert.SignatureAlgorithm]
	if alg == "" {
		alg = cert.SignatureAlgorithm.String()
	}

	o := newStruct()
	o.setInt("version", int64(cert.Version))
	o.setStr("thumbprint", hex.EncodeToString(sum[:]))
	o.setStr("issuer", oneLine(cert.RawIssuer))
	o.setStr("subject", oneLine(cert.RawSubject))
	o.setStr("serial", strings.Join(parts, ":"))
	o.setStr("algorithm", alg)
	o.setInt("not_before", cert.NotBefore.Unix())
	o.setInt("not_after", cert.NotAfter.Unix())

	if oid := signatureOID(cert); oid != "" {
		o.setStr("algorithm_oid", oid)
	}

	return o
}

// signatureOID is the object identifier of the algorithm the certificate is
// signed with; the standard library only names the algorithms it knows.
func signatureOID(cert *x509.Certificate) string {
	var outer struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}

	if _, err := asn1.Unmarshal(cert.Raw, &outer); err != nil {
		return ""
	}

	return outer.Alg.Algorithm.String()
}

// readSignature parses the certificate table entry at off. Like libyara it
// takes the first SignerInfo, which names its certificate by issuer and serial
// number; nil when the entry is not a signature that names one.
func (pi *peInfo) readSignature(off, size int64) *peSignature {
	buf := make([]byte, size)
	if !pi.r.c.readAt(buf, off) {
		return nil
	}

	if int64(binary.LittleEndian.Uint32(buf)) > size || binary.LittleEndian.Uint16(buf[6:]) != 2 {
		return nil
	}

	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}

	if _, err := asn1.Unmarshal(buf[8:], &ci); err != nil {
		return nil
	}

	var sd pkcs7Signed
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil
	}

	sig := &peSignature{}

	for rest := sd.Certs.Bytes; len(rest) > 0 && len(sig.certs) < peMaxCerts; {
		var raw asn1.RawValue

		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			break
		}

		if cert, err := x509.ParseCertificate(raw.FullBytes); err == nil {
			sig.certs = append(sig.certs, cert)
		}
	}

	var si asn1.RawValue
	if _, err := asn1.Unmarshal(sd.Signers.Bytes, &si); err != nil {
		return nil
	}

	var version int

	inner, err := asn1.Unmarshal(si.Bytes, &version)
	if err != nil {
		return nil
	}

	var id struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}

	if _, err := asn1.Unmarshal(inner, &id); err != nil || id.Serial == nil {
		return nil
	}

	for _, cert := range sig.certs {
		if bytes.Equal(cert.RawIssuer, id.Issuer.FullBytes) && cert.SerialNumber.Cmp(id.Serial) == 0 {
			sig.signer = cert
			break
		}
	}

	if sig.signer == nil {
		return nil
	}

	sig.digestAlg, sig.digest = contentDigest(sd.Content.FullBytes)

	return sig
}

// contentDigest reads the digest an Authenticode signature states for the file,
// from the SpcIndirectDataContent it signs. Both are empty when it is not there
// or uses an algorithm that has no name here.
func contentDigest(encap []byte) (alg, digest string) {
	var enc struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}

	if _, err := asn1.Unmarshal(encap, &enc); err != nil {
		return "", ""
	}

	var ic struct {
		Data   asn1.RawValue
		Digest struct {
			Alg    pkix.AlgorithmIdentifier
			Digest []byte
		}
	}

	if _, err := asn1.Unmarshal(enc.Content.Bytes, &ic); err != nil {
		return "", ""
	}

	name := digestNames[ic.Digest.Alg.Algorithm.String()]
	if name == "" || len(ic.Digest.Digest) == 0 {
		return "", ""
	}

	return name, hex.EncodeToString(ic.Digest.Digest)
}
