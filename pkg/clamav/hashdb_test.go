package clamav

import (
	"strings"
	"testing"
)

func TestLoadHDB(t *testing.T) {
	sha1 := strings.Repeat("a", 40)
	sha256 := strings.Repeat("B", 64)
	in := strings.Join([]string{
		"# comment",
		"",
		md5Old + ":10:Exact.Size",
		md5New + ":*:Any.Size",
		sha1 + ":5:Sha1.Sig",
		sha256 + ":7:Sha256.Sig",
		"short:1:Bad.Length",
		md5Old + ":notnum:Bad.Size",
		md5Old + ":1:",
		"onlytwo:fields",
	}, "\n")

	s := NewHDBStore()
	if err := s.LoadHDB(strings.NewReader(in), "t"); err != nil {
		t.Fatal(err)
	}

	if s.TotalCount() != 4 {
		t.Fatalf("TotalCount = %d, want 4", s.TotalCount())
	}
	if _, ok := s.LookupMD5(md5Old, 10); !ok {
		t.Error("exact size should match")
	}
	if _, ok := s.LookupMD5(md5Old, 11); ok {
		t.Error("wrong size must not match")
	}
	if _, ok := s.LookupMD5(strings.ToUpper(md5New), 999); !ok {
		t.Error("wildcard size should match any size, case-insensitively")
	}
	if _, ok := s.LookupSHA1(sha1, 5); !ok {
		t.Error("sha1 missing")
	}
	if _, ok := s.LookupSHA256(strings.ToLower(sha256), 7); !ok {
		t.Error("sha256 should be stored lowercased")
	}
}

func TestLoadMDBSizeComesFirst(t *testing.T) {
	in := "4096:" + md5Old + ":Sect.Exact\n*:" + md5New + ":Sect.Any\nbad:" + md5Old + ":X\n1:zz:Bad.Hash\n"

	s := NewMDBStore()
	if err := s.LoadMDB(strings.NewReader(in), "t"); err != nil {
		t.Fatal(err)
	}

	if s.TotalCount() != 2 {
		t.Fatalf("TotalCount = %d, want 2", s.TotalCount())
	}
	if e, ok := s.LookupMD5(md5Old, 4096); !ok || e.Name != "Sect.Exact" {
		t.Errorf("exact section = %+v, %v", e, ok)
	}
	if _, ok := s.LookupMD5(md5Old, 1); ok {
		t.Error("wrong section size must not match")
	}
	if _, ok := s.LookupMD5(md5New, 1); !ok {
		t.Error("wildcard section size should match")
	}
}
