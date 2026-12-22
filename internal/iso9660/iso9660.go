package iso9660

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"
)

const SectorSize = 2048

const (
	rripERID  = "RRIP_1991A"
	rripERDes = "THE ROCK RIDGE INTERCHANGE PROTOCOL PROVIDES SUPPORT FOR POSIX FILE SYSTEM SEMANTICS"
	rripERSrc = "PLEASE CONTACT DISC PUBLISHER FOR SPECIFICATION SOURCE.  SEE PUBLISHER IDENTIFIER IN PRIMARY VOLUME DESCRIPTOR FOR CONTACT INFORMATION."
)

var (
	ErrInvalidFile = errors.New("iso9660: invalid file entry")
	ErrCorrupt     = errors.New("iso9660: malformed ISO9660/RockRidge image")
)

// File describes one root-level file inside a generated ISO9660 + Rock Ridge image.
type File struct {
	Name string
	Data []byte
	Mode uint32
}

// NoCloudSeed holds cloud-init NoCloud (cidata) payloads for Linux GenericCloud guests.
type NoCloudSeed struct {
	InstanceID    string
	Hostname      string
	UserData      string
	NetworkConfig string
	ExtraFiles    []File
}

// BuildNoCloud constructs a deterministic ISO9660 + Rock Ridge ("RRIP_1991A") image with volume ID "cidata".
func BuildNoCloud(seed NoCloudSeed) ([]byte, error) {
	instID := strings.TrimSpace(seed.InstanceID)
	if instID == "" {
		instID = "gorgon-instance"
	}
	host := strings.TrimSpace(seed.Hostname)
	if host == "" {
		host = "gorgon-guest"
	}
	meta := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", instID, host)
	userData := seed.UserData
	if strings.TrimSpace(userData) == "" {
		userData = "#cloud-config\n{}\n"
	}

	files := []File{
		{Name: "meta-data", Data: []byte(meta), Mode: 0o644},
		{Name: "user-data", Data: []byte(userData), Mode: 0o644},
	}
	if strings.TrimSpace(seed.NetworkConfig) != "" {
		files = append(files, File{
			Name: "network-config",
			Data: []byte(seed.NetworkConfig),
			Mode: 0o644,
		})
	}
	files = append(files, seed.ExtraFiles...)

	epoch := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return Build("cidata", files, epoch)
}

// WriteNoCloud writes a cloud-init cidata ISO image atomically to dstPath.
func WriteNoCloud(dstPath string, seed NoCloudSeed) error {
	img, err := BuildNoCloud(seed)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp-%d", dstPath, os.Getpid())
	if err := os.WriteFile(tmp, img, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

// Build creates a minimal ECMA-119 + SUSP/RRIP ("RRIP_1991A") ISO9660 image in pure Go.
func Build(volumeID string, files []File, modTime time.Time) ([]byte, error) {
	if modTime.IsZero() {
		modTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	} else {
		modTime = modTime.UTC()
	}

	normalized := make([]File, 0, len(files))
	seen := make(map[string]bool, len(files))
	for _, f := range files {
		clean := strings.TrimPrefix(path.Clean(strings.TrimSpace(f.Name)), "/")
		if clean == "" || clean == "." || clean == ".." || strings.Contains(clean, "/") {
			return nil, fmt.Errorf("%w: %q must be a root-level filename", ErrInvalidFile, f.Name)
		}
		if len(clean) > 150 {
			return nil, fmt.Errorf("%w: %q exceeds Rock Ridge NM limit", ErrInvalidFile, clean)
		}
		if seen[clean] {
			return nil, fmt.Errorf("%w: duplicate filename %q", ErrInvalidFile, clean)
		}
		seen[clean] = true
		mode := f.Mode & 0o7777
		if mode == 0 {
			mode = 0o644
		}
		normalized = append(normalized, File{
			Name: clean,
			Data: append([]byte(nil), f.Data...),
			Mode: mode,
		})
	}
	sort.Slice(normalized, func(i, j int) bool {
		return normalized[i].Name < normalized[j].Name
	})

	// Layout:
	// Sectors 0..15:  System Area (zeroed)
	// Sector 16:      Primary Volume Descriptor (PVD)
	// Sector 17:      Volume Descriptor Set Terminator (VDST)
	// Sector 18:      Type-L Path Table
	// Sector 19:      Type-M Path Table
	// Sector 20:      SUSP Continuation Area holding RRIP_1991A ER descriptor
	// Sectors 21..N:  Root Directory Extent
	// Sectors N+1..:  File Data Extents
	const contAreaSector = uint32(20)
	const rootDirSector = uint32(21)

	erRecord := buildRRIPER()

	placeholderExtents := make([]uint32, len(normalized))
	pass1Dir := packRootDirectory(rootDirSector, SectorSize, contAreaSector, uint32(len(erRecord)), normalized, placeholderExtents, modTime)
	numRootSectors := uint32(len(pass1Dir) / SectorSize)
	if numRootSectors == 0 {
		numRootSectors = 1
	}

	cursor := rootDirSector + numRootSectors
	extents := make([]uint32, len(normalized))
	for i, f := range normalized {
		extents[i] = cursor
		blocks := uint32((len(f.Data) + SectorSize - 1) / SectorSize)
		if blocks == 0 {
			blocks = 1
		}
		cursor += blocks
	}
	totalSectors := cursor
	rootDirBytes := packRootDirectory(rootDirSector, numRootSectors*SectorSize, contAreaSector, uint32(len(erRecord)), normalized, extents, modTime)

	img := make([]byte, int(totalSectors)*SectorSize)

	// Sector 16: PVD
	pvd := img[16*SectorSize : 17*SectorSize]
	pvd[0] = 0x01
	copy(pvd[1:6], "CD001")
	pvd[6] = 0x01
	writeSpacePaddedASCII(pvd[8:40], "LINUX")
	writeSpacePaddedASCII(pvd[40:72], volumeID)
	putBothEndian32(pvd[80:88], totalSectors)
	putBothEndian16(pvd[120:124], 1)
	putBothEndian16(pvd[124:128], 1)
	putBothEndian16(pvd[128:132], SectorSize)
	putBothEndian32(pvd[132:140], 10)
	binary.LittleEndian.PutUint32(pvd[140:144], 18)
	binary.BigEndian.PutUint32(pvd[148:152], 19)

	pvdRoot := buildDirRecord(rootDirSector, numRootSectors*SectorSize, true, []byte{0x00}, modTime, nil)
	copy(pvd[156:190], pvdRoot)

	writeSpacePaddedASCII(pvd[190:318], "")
	writeSpacePaddedASCII(pvd[318:446], "GORGON")
	writeSpacePaddedASCII(pvd[446:574], "GORGON VM ORCHESTRATOR")
	writeSpacePaddedASCII(pvd[574:702], "GORGON NOCLOUD ISO9660 BUILDER")
	writeSpacePaddedASCII(pvd[702:739], "")
	writeSpacePaddedASCII(pvd[739:776], "")
	writeSpacePaddedASCII(pvd[776:813], "")

	decTime := formatPVDTime(modTime)
	copy(pvd[813:830], decTime)
	copy(pvd[830:847], decTime)
	copy(pvd[847:864], append([]byte("0000000000000000"), 0x00))
	copy(pvd[864:881], decTime)
	pvd[881] = 0x01

	// Sector 17: VDST
	vdst := img[17*SectorSize : 18*SectorSize]
	vdst[0] = 0xff
	copy(vdst[1:6], "CD001")
	vdst[6] = 0x01

	// Sector 18 & 19: Type-L and Type-M Path Tables
	ptL := img[18*SectorSize : 19*SectorSize]
	ptL[0] = 1
	binary.LittleEndian.PutUint32(ptL[2:6], rootDirSector)
	binary.LittleEndian.PutUint16(ptL[6:8], 1)

	ptM := img[19*SectorSize : 20*SectorSize]
	ptM[0] = 1
	binary.BigEndian.PutUint32(ptM[2:6], rootDirSector)
	binary.BigEndian.PutUint16(ptM[6:8], 1)

	// Sector 20: SUSP Continuation Area (RRIP_1991A ER record)
	copy(img[int(contAreaSector)*SectorSize:], erRecord)

	// Sectors 21..: Root Directory Extent
	copy(img[int(rootDirSector)*SectorSize:], rootDirBytes)

	// Data Extents
	for i, f := range normalized {
		start := int(extents[i]) * SectorSize
		copy(img[start:start+len(f.Data)], f.Data)
	}
	return img, nil
}

// ReadFiles parses an ISO9660 + Rock Ridge image (including SUSP CE -> ER continuation) for verification.
func ReadFiles(img []byte) (string, map[string]File, error) {
	if len(img) < 22*SectorSize {
		return "", nil, fmt.Errorf("%w: image smaller than 22 sectors (%d bytes)", ErrCorrupt, len(img))
	}
	pvd := img[16*SectorSize : 17*SectorSize]
	if pvd[0] != 0x01 || string(pvd[1:6]) != "CD001" {
		return "", nil, fmt.Errorf("%w: missing PVD CD001 signature", ErrCorrupt)
	}
	volID := strings.TrimRight(string(pvd[40:72]), " ")

	rootRec := pvd[156:190]
	rootLBA := binary.LittleEndian.Uint32(rootRec[2:6])
	rootLen := binary.LittleEndian.Uint32(rootRec[10:14])
	rootStart := int(rootLBA) * SectorSize
	rootEnd := rootStart + int(rootLen)
	if rootStart < 0 || rootEnd > len(img) || rootLen == 0 {
		return "", nil, fmt.Errorf("%w: invalid root directory extent", ErrCorrupt)
	}

	out := make(map[string]File)
	hasSP := false
	hasER := false

	for secOff := rootStart; secOff < rootEnd; secOff += SectorSize {
		secEnd := secOff + SectorSize
		if secEnd > rootEnd {
			secEnd = rootEnd
		}
		sec := img[secOff:secEnd]
		pos := 0
		for pos < len(sec) {
			recLen := int(sec[pos])
			if recLen == 0 {
				break
			}
			if pos+recLen > len(sec) || recLen < 34 {
				return "", nil, fmt.Errorf("%w: invalid directory record length %d", ErrCorrupt, recLen)
			}
			rec := sec[pos : pos+recLen]
			pos += recLen

			extLBA := binary.LittleEndian.Uint32(rec[2:6])
			dataLen := binary.LittleEndian.Uint32(rec[10:14])
			flags := rec[25]
			fiLen := int(rec[32])
			if 33+fiLen > len(rec) {
				return "", nil, fmt.Errorf("%w: truncated file identifier", ErrCorrupt)
			}
			fi := rec[33 : 33+fiLen]
			suStart := 33 + fiLen
			if fiLen%2 == 0 {
				suStart++
			}

			var rrName string
			var rrMode uint32
			if suStart < len(rec) {
				sp, er, nm, mode, err := parseSUSP(img, rec[suStart:])
				if err != nil {
					return "", nil, err
				}
				if sp {
					hasSP = true
				}
				if er {
					hasER = true
				}
				rrName = nm
				rrMode = mode
			}
			if fiLen == 1 && (fi[0] == 0x00 || fi[0] == 0x01) {
				continue
			}
			if flags&0x02 != 0 {
				continue
			}
			name := rrName
			if name == "" {
				name = strings.TrimSuffix(string(fi), ";1")
			}
			dataStart := int(extLBA) * SectorSize
			dataEnd := dataStart + int(dataLen)
			if dataStart < 0 || dataEnd > len(img) {
				return "", nil, fmt.Errorf("%w: file %q extent out of bounds", ErrCorrupt, name)
			}
			payload := make([]byte, int(dataLen))
			copy(payload, img[dataStart:dataEnd])
			out[name] = File{
				Name: name,
				Data: payload,
				Mode: rrMode & 0o7777,
			}
		}
	}
	if !hasSP || !hasER {
		return "", nil, fmt.Errorf("%w: missing Rock Ridge SUSP SP (%v) or ER RRIP_1991A (%v)", ErrCorrupt, hasSP, hasER)
	}
	return volID, out, nil
}

func packRootDirectory(
	rootLBA uint32,
	rootByteLen uint32,
	contLBA uint32,
	contLen uint32,
	files []File,
	extents []uint32,
	modTime time.Time,
) []byte {
	const sIfDir = uint32(0o040000)
	const sIfReg = uint32(0o100000)

	var records [][]byte
	var dotSU bytes.Buffer
	dotSU.Write([]byte{'S', 'P', 7, 1, 0xbe, 0xef, 0x00})
	dotSU.Write(buildRRIPPX(sIfDir|0o755, 2, 0, 0, 1))
	dotSU.Write(buildSUSPCE(contLBA, 0, contLen))
	records = append(records, buildDirRecord(rootLBA, rootByteLen, true, []byte{0x00}, modTime, dotSU.Bytes()))

	dotDotSU := buildRRIPPX(sIfDir|0o755, 2, 0, 0, 1)
	records = append(records, buildDirRecord(rootLBA, rootByteLen, true, []byte{0x01}, modTime, dotDotSU))

	for i, f := range files {
		isoID := []byte(fmt.Sprintf("F%07d.DAT;1", i+1))
		var su bytes.Buffer
		su.Write(buildRRIPPX(sIfReg|(f.Mode&0o7777), 1, 0, 0, uint32(i+2)))
		su.Write(buildRRIPNM(f.Name))
		records = append(records, buildDirRecord(extents[i], uint32(len(f.Data)), false, isoID, modTime, su.Bytes()))
	}

	var out []byte
	curSec := make([]byte, SectorSize)
	off := 0
	for _, rec := range records {
		if off+len(rec) > SectorSize {
			out = append(out, curSec...)
			curSec = make([]byte, SectorSize)
			off = 0
		}
		copy(curSec[off:], rec)
		off += len(rec)
	}
	out = append(out, curSec...)
	return out
}

func buildDirRecord(extentLBA, dataLen uint32, isDir bool, fileID []byte, t time.Time, systemUse []byte) []byte {
	baseLen := 33 + len(fileID)
	if len(fileID)%2 == 0 {
		baseLen++
	}
	totalLen := baseLen + len(systemUse)
	if totalLen%2 != 0 {
		totalLen++
	}
	rec := make([]byte, totalLen)
	rec[0] = byte(totalLen)
	putBothEndian32(rec[2:10], extentLBA)
	putBothEndian32(rec[10:18], dataLen)
	rec[18] = byte(t.Year() - 1900)
	rec[19] = byte(t.Month())
	rec[20] = byte(t.Day())
	rec[21] = byte(t.Hour())
	rec[22] = byte(t.Minute())
	rec[23] = byte(t.Second())
	if isDir {
		rec[25] = 0x02
	}
	putBothEndian16(rec[28:32], 1)
	rec[32] = byte(len(fileID))
	copy(rec[33:33+len(fileID)], fileID)
	copy(rec[baseLen:baseLen+len(systemUse)], systemUse)
	return rec
}

func buildRRIPPX(mode, nlinks, uid, gid, ino uint32) []byte {
	px := make([]byte, 44)
	px[0], px[1], px[2], px[3] = 'P', 'X', 44, 1
	putBothEndian32(px[4:12], mode)
	putBothEndian32(px[12:20], nlinks)
	putBothEndian32(px[20:28], uid)
	putBothEndian32(px[28:36], gid)
	putBothEndian32(px[36:44], ino)
	return px
}

func buildRRIPNM(name string) []byte {
	nm := make([]byte, 5+len(name))
	nm[0], nm[1], nm[2], nm[3], nm[4] = 'N', 'M', byte(len(nm)), 1, 0
	copy(nm[5:], name)
	return nm
}

func buildSUSPCE(block, offset, length uint32) []byte {
	ce := make([]byte, 28)
	ce[0], ce[1], ce[2], ce[3] = 'C', 'E', 28, 1
	putBothEndian32(ce[4:12], block)
	putBothEndian32(ce[12:20], offset)
	putBothEndian32(ce[20:28], length)
	return ce
}

func buildRRIPER() []byte {
	total := 8 + len(rripERID) + len(rripERDes) + len(rripERSrc)
	er := make([]byte, total)
	er[0], er[1] = 'E', 'R'
	er[2] = byte(total)
	er[3] = 1
	er[4] = byte(len(rripERID))
	er[5] = byte(len(rripERDes))
	er[6] = byte(len(rripERSrc))
	er[7] = 1
	off := 8
	off += copy(er[off:], rripERID)
	off += copy(er[off:], rripERDes)
	copy(er[off:], rripERSrc)
	return er
}

func parseSUSP(fullImg, su []byte) (spOK, erOK bool, name string, mode uint32, err error) {
	queue := [][]byte{su}
	hops := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		pos := 0
		for pos+4 <= len(cur) {
			el := int(cur[pos+2])
			if el < 4 || pos+el > len(cur) {
				break
			}
			entry := cur[pos : pos+el]
			pos += el
			switch {
			case entry[0] == 'S' && entry[1] == 'P' && el >= 7:
				if entry[4] == 0xbe && entry[5] == 0xef {
					spOK = true
				}
			case entry[0] == 'P' && entry[1] == 'X' && el >= 36:
				mode = binary.LittleEndian.Uint32(entry[4:8])
			case entry[0] == 'N' && entry[1] == 'M' && el > 5:
				name += string(entry[5:])
			case entry[0] == 'E' && entry[1] == 'R' && el >= 8:
				idLen := int(entry[4])
				if 8+idLen <= len(entry) && string(entry[8:8+idLen]) == rripERID {
					erOK = true
				}
			case entry[0] == 'C' && entry[1] == 'E' && el >= 28:
				hops++
				if hops > 8 {
					return false, false, "", 0, fmt.Errorf("%w: excessive SUSP CE continuation hops", ErrCorrupt)
				}
				blk := binary.LittleEndian.Uint32(entry[4:8])
				off := binary.LittleEndian.Uint32(entry[12:16])
				ln := binary.LittleEndian.Uint32(entry[20:24])
				start := int(blk)*SectorSize + int(off)
				end := start + int(ln)
				if start < 0 || end > len(fullImg) {
					return false, false, "", 0, fmt.Errorf("%w: SUSP CE target out of bounds", ErrCorrupt)
				}
				queue = append(queue, fullImg[start:end])
			}
		}
	}
	return spOK, erOK, name, mode, nil
}

func writeSpacePaddedASCII(dst []byte, s string) {
	for i := range dst {
		dst[i] = ' '
	}
	copy(dst, s)
}

func formatPVDTime(t time.Time) []byte {
	s := fmt.Sprintf("%04d%02d%02d%02d%02d%02d00",
		t.Year(), int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second())
	out := make([]byte, 17)
	copy(out[:16], s)
	return out
}

func putBothEndian16(dst []byte, v uint16) {
	binary.LittleEndian.PutUint16(dst[0:2], v)
	binary.BigEndian.PutUint16(dst[2:4], v)
}

func putBothEndian32(dst []byte, v uint32) {
	binary.LittleEndian.PutUint32(dst[0:4], v)
	binary.BigEndian.PutUint32(dst[4:8], v)
}
