package scanner

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

const (
	peSignatureOffset = 0x3C
	peSignatureSize   = 4
	coffHeaderSize    = 20
	sectionHeaderSize = 40
)

// PESection represents a parsed PE section with its hashes.
type PESection struct {
	Name        string
	Size        int64
	Offset      int64
	VirtualSize int64
	MD5         string
	SHA1        string
	SHA256      string
}

const (
	// maxZeroSectionSize caps the zero-filled sections (.bss) that get hashed;
	// a crafted header could otherwise claim gigabytes.
	maxZeroSectionSize = 16 << 20

	// maxZeroHashedBytes bounds all zero-section hashing for one file.
	maxZeroHashedBytes = 64 << 20
)

// hashBudget limits the work one file's section headers can cause.
type hashBudget struct {
	rawLeft  int64 // bytes of file data left to hash: sections must not overlap their way past the file size
	zeroLeft int64
}

// ParsePESections reads a PE file and returns section info with precomputed
// hashes. Sections that extend past the end of the file, or that would exceed
// the hashing budget, are returned without hashes.
func ParsePESections(ctx context.Context, r io.ReadSeeker) ([]PESection, error) {
	fileSize, err := r.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, fmt.Errorf("failed to determine PE size: %w", err)
	}

	if _, err := r.Seek(peSignatureOffset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to e_lfanew: %w", err)
	}

	var eLfanew uint32
	if err := binary.Read(r, binary.LittleEndian, &eLfanew); err != nil {
		return nil, fmt.Errorf("failed to read e_lfanew: %w", err)
	}

	if eLfanew < 64 {
		return nil, fmt.Errorf("invalid PE signature offset: %d", eLfanew)
	}

	if _, err := r.Seek(int64(eLfanew), io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to PE signature: %w", err)
	}

	var peSig [peSignatureSize]byte
	if _, err := io.ReadFull(r, peSig[:]); err != nil {
		return nil, fmt.Errorf("failed to read PE signature: %w", err)
	}

	if peSig[0] != 'P' || peSig[1] != 'E' || peSig[2] != 0 || peSig[3] != 0 {
		return nil, fmt.Errorf("invalid PE signature: %x", peSig)
	}

	coffOffset := int64(eLfanew) + peSignatureSize

	// COFF header: machine(2) sections(2) timestamp(4) symtab(4) nsyms(4) optsize(2) chars(2).
	var coff [coffHeaderSize]byte
	if _, err := r.Seek(coffOffset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek to COFF header: %w", err)
	}

	if _, err := io.ReadFull(r, coff[:]); err != nil {
		return nil, fmt.Errorf("failed to read COFF header: %w", err)
	}

	numberOfSections := binary.LittleEndian.Uint16(coff[2:4])
	sizeOfOptionalHeader := binary.LittleEndian.Uint16(coff[16:18])

	if numberOfSections == 0 || numberOfSections > 96 {
		return nil, fmt.Errorf("invalid number of sections: %d", numberOfSections)
	}

	sectionsOffset := coffOffset + coffHeaderSize + int64(sizeOfOptionalHeader)

	sections := make([]PESection, 0, numberOfSections)
	for i := uint16(0); i < numberOfSections; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		section, err := parseSectionHeader(r, sectionsOffset+int64(i)*sectionHeaderSize)
		if err != nil {
			return nil, fmt.Errorf("failed to parse section %d: %w", i, err)
		}

		sections = append(sections, section)
	}

	budget := hashBudget{rawLeft: fileSize, zeroLeft: maxZeroHashedBytes}

	for i := range sections {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := hashSection(ctx, r, &sections[i], fileSize, &budget); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}

			log.Debug("Skipping unhashable PE section", "section", sections[i].Name, "error", err)
		}
	}

	return sections, nil
}

// parseSectionHeader reads a PE section header.
func parseSectionHeader(r io.ReadSeeker, offset int64) (PESection, error) {
	if _, err := r.Seek(offset, io.SeekStart); err != nil {
		return PESection{}, err
	}

	var nameRaw [8]byte
	if _, err := io.ReadFull(r, nameRaw[:]); err != nil {
		return PESection{}, fmt.Errorf("failed to read section name: %w", err)
	}

	var virtualSize uint32
	var virtualAddress uint32
	var sizeOfRawData uint32
	var pointerToRawData uint32

	if err := binary.Read(r, binary.LittleEndian, &virtualSize); err != nil {
		return PESection{}, fmt.Errorf("failed to read virtual size: %w", err)
	}

	if err := binary.Read(r, binary.LittleEndian, &virtualAddress); err != nil {
		return PESection{}, fmt.Errorf("failed to read virtual address: %w", err)
	}

	if err := binary.Read(r, binary.LittleEndian, &sizeOfRawData); err != nil {
		return PESection{}, fmt.Errorf("failed to read raw data size: %w", err)
	}

	if err := binary.Read(r, binary.LittleEndian, &pointerToRawData); err != nil {
		return PESection{}, fmt.Errorf("failed to read pointer to raw data: %w", err)
	}

	name, _, _ := strings.Cut(string(nameRaw[:]), "\x00")

	return PESection{
		Name:        name,
		Size:        int64(sizeOfRawData),
		Offset:      int64(pointerToRawData),
		VirtualSize: int64(virtualSize),
	}, nil
}

// hashSection computes the MD5, SHA1 and SHA256 of a section's raw data, or of
// VirtualSize zero bytes for a section with no file data (.bss).
func hashSection(ctx context.Context, r io.ReadSeeker, section *PESection, fileSize int64, budget *hashBudget) error {
	if section.Offset == 0 && section.Size == 0 {
		if section.VirtualSize <= 0 {
			return nil
		}

		if section.VirtualSize > maxZeroSectionSize || section.VirtualSize > budget.zeroLeft {
			return fmt.Errorf("zero-filled section of %d bytes exceeds the hashing budget", section.VirtualSize)
		}

		budget.zeroLeft -= section.VirtualSize

		return hashInto(ctx, section, io.LimitReader(zeroReader{}, section.VirtualSize))
	}

	if section.Offset == 0 {
		return nil
	}

	if section.Offset+section.Size > fileSize {
		return fmt.Errorf("section data [%d, %d) extends past end of file (%d bytes)", section.Offset, section.Offset+section.Size, fileSize)
	}

	if section.Size > budget.rawLeft {
		return fmt.Errorf("section of %d bytes exceeds the remaining hashing budget (%d)", section.Size, budget.rawLeft)
	}

	budget.rawLeft -= section.Size

	if _, err := r.Seek(section.Offset, io.SeekStart); err != nil {
		return fmt.Errorf("failed to seek to section data: %w", err)
	}

	return hashInto(ctx, section, io.LimitReader(r, section.Size))
}

// zeroReader is an io.Reader that always returns zero bytes.
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// hashInto streams src through all three hashes and stores the results,
// checking ctx between chunks.
func hashInto(ctx context.Context, section *PESection, src io.Reader) error {
	md5Hasher, sha1Hasher, sha256Hasher := md5.New(), sha1.New(), sha256.New()
	multiWriter := io.MultiWriter(md5Hasher, sha1Hasher, sha256Hasher)

	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		n, err := src.Read(buf)
		if n > 0 {
			multiWriter.Write(buf[:n])
		}

		if err == io.EOF {
			break
		}

		if err != nil {
			return fmt.Errorf("failed to read section data: %w", err)
		}
	}

	section.MD5 = hashToHex(md5Hasher)
	section.SHA1 = hashToHex(sha1Hasher)
	section.SHA256 = hashToHex(sha256Hasher)

	return nil
}

// hashToHex converts a hash.Hash to a lowercase hex string.
func hashToHex(h hash.Hash) string {
	return hex.EncodeToString(h.Sum(nil))
}
