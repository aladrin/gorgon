package iso9660

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strings"
)

// OpenPathSection resolves a regular file at relPath (e.g. "boot/isolinux/linux")
// inside an ISO9660 / Rock Ridge image and returns a streaming SectionReader over its extent.
func OpenPathSection(r io.ReaderAt, totalSize int64, relPath string) (*io.SectionReader, error) {
	clean := strings.Trim(strings.TrimSpace(relPath), "/")
	if clean == "" {
		return nil, fmt.Errorf("%w: empty ISO9660 path", ErrInvalidFile)
	}
	parts := strings.Split(clean, "/")

	if totalSize < 17*SectorSize {
		return nil, fmt.Errorf("%w: image smaller than 17 sectors (%d bytes)", ErrCorrupt, totalSize)
	}

	var pvd [SectorSize]byte
	if _, err := r.ReadAt(pvd[:], 16*SectorSize); err != nil {
		return nil, fmt.Errorf("iso9660: read PVD: %w", err)
	}
	if pvd[0] != 0x01 || string(pvd[1:6]) != "CD001" {
		return nil, fmt.Errorf("%w: missing PVD CD001 signature", ErrCorrupt)
	}

	curLBA := binary.LittleEndian.Uint32(pvd[156+2 : 156+6])
	curLen := binary.LittleEndian.Uint32(pvd[156+10 : 156+14])

	for idx, seg := range parts {
		wantLast := idx == len(parts)-1
		dirStart := int64(curLBA) * SectorSize
		if curLen == 0 || curLen > 16*1024*1024 || dirStart < 0 || dirStart+int64(curLen) > totalSize {
			return nil, fmt.Errorf("%w: directory extent out of bounds (lba=%d len=%d)", ErrCorrupt, curLBA, curLen)
		}
		dirBuf := make([]byte, int(curLen))
		if _, err := r.ReadAt(dirBuf, dirStart); err != nil {
			return nil, fmt.Errorf("iso9660: read directory extent: %w", err)
		}

		extLBA, extLen, isDir, found, err := lookupDirEntry(r, totalSize, dirBuf, seg)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("iso9660: path %q (segment %q) not found in image", clean, seg)
		}
		if !wantLast {
			if !isDir {
				return nil, fmt.Errorf("iso9660: %q is not a directory while resolving %q", seg, clean)
			}
			curLBA = extLBA
			curLen = extLen
			continue
		}
		if isDir {
			return nil, fmt.Errorf("iso9660: %q is a directory, expected regular file", clean)
		}
		fileStart := int64(extLBA) * SectorSize
		if fileStart < 0 || fileStart+int64(extLen) > totalSize {
			return nil, fmt.Errorf("%w: file %q extent out of bounds (lba=%d len=%d)", ErrCorrupt, clean, extLBA, extLen)
		}
		return io.NewSectionReader(r, fileStart, int64(extLen)), nil
	}
	return nil, fmt.Errorf("iso9660: path %q not resolved", clean)
}

// ExtractPath returns the raw bytes of relPath inside an ISO9660 / Rock Ridge image.
func ExtractPath(r io.ReaderAt, totalSize int64, relPath string) ([]byte, error) {
	sec, err := OpenPathSection(r, totalSize, relPath)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(sec)
}

// ExtractPathToFile streams relPath from isoPath atomically to dstPath with fsync.
func ExtractPathToFile(isoPath, relPath, dstPath string) (int64, error) {
	in, err := os.Open(isoPath)
	if err != nil {
		return 0, err
	}
	defer in.Close()

	st, err := in.Stat()
	if err != nil {
		return 0, err
	}
	sec, err := OpenPathSection(in, st.Size(), relPath)
	if err != nil {
		return 0, err
	}

	tmpPath := fmt.Sprintf("%s.tmp-%d", dstPath, os.Getpid())
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer func() {
		if out != nil {
			_ = out.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	n, err := io.Copy(out, sec)
	if err != nil {
		return 0, err
	}
	if err := out.Sync(); err != nil {
		return 0, err
	}
	if err := out.Close(); err != nil {
		return 0, err
	}
	out = nil
	if err := os.Rename(tmpPath, dstPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	return n, nil
}

func lookupDirEntry(
	r io.ReaderAt,
	totalSize int64,
	dirBuf []byte,
	wantName string,
) (extLBA, dataLen uint32, isDir, found bool, err error) {
	for secOff := 0; secOff < len(dirBuf); secOff += SectorSize {
		secEnd := secOff + SectorSize
		if secEnd > len(dirBuf) {
			secEnd = len(dirBuf)
		}
		sec := dirBuf[secOff:secEnd]
		pos := 0
		for pos < len(sec) {
			recLen := int(sec[pos])
			if recLen == 0 {
				break
			}
			if recLen < 34 || pos+recLen > len(sec) {
				return 0, 0, false, false, fmt.Errorf("%w: invalid directory record length %d", ErrCorrupt, recLen)
			}
			rec := sec[pos : pos+recLen]
			pos += recLen

			fiLen := int(rec[32])
			if 33+fiLen > len(rec) {
				return 0, 0, false, false, fmt.Errorf("%w: truncated file identifier", ErrCorrupt)
			}
			fi := rec[33 : 33+fiLen]
			if fiLen == 1 && (fi[0] == 0x00 || fi[0] == 0x01) {
				continue
			}

			suStart := 33 + fiLen
			if fiLen%2 == 0 {
				suStart++
			}
			var rrName string
			if suStart < len(rec) {
				rrName, err = parseRockRidgeNameReaderAt(r, totalSize, rec[suStart:])
				if err != nil {
					return 0, 0, false, false, err
				}
			}

			isoBase := strings.TrimSuffix(string(fi), ";1")
			isoBase = strings.TrimSuffix(isoBase, ".")

			matched := false
			if rrName != "" && rrName == wantName {
				matched = true
			} else if strings.EqualFold(isoBase, wantName) {
				matched = true
			}
			if matched {
				lba := binary.LittleEndian.Uint32(rec[2:6])
				dlen := binary.LittleEndian.Uint32(rec[10:14])
				dirFlag := (rec[25] & 0x02) != 0
				return lba, dlen, dirFlag, true, nil
			}
		}
	}
	return 0, 0, false, false, nil
}

func parseRockRidgeNameReaderAt(r io.ReaderAt, totalSize int64, su []byte) (string, error) {
	queue := [][]byte{su}
	hops := 0
	var name strings.Builder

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
			case entry[0] == 'N' && entry[1] == 'M' && el > 5:
				flags := entry[4]
				if flags&(0x02|0x04) == 0 {
					name.Write(entry[5:])
				}
			case entry[0] == 'C' && entry[1] == 'E' && el >= 28:
				hops++
				if hops > 8 {
					return "", fmt.Errorf("%w: excessive SUSP CE continuation hops", ErrCorrupt)
				}
				blk := binary.LittleEndian.Uint32(entry[4:8])
				off := binary.LittleEndian.Uint32(entry[12:16])
				ln := binary.LittleEndian.Uint32(entry[20:24])
				start := int64(blk)*SectorSize + int64(off)
				if ln > 65536 || start < 0 || start+int64(ln) > totalSize {
					return "", fmt.Errorf("%w: SUSP CE target out of bounds", ErrCorrupt)
				}
				cont := make([]byte, int(ln))
				if _, err := r.ReadAt(cont, start); err != nil {
					return "", err
				}
				queue = append(queue, cont)
			}
		}
	}
	return name.String(), nil
}
