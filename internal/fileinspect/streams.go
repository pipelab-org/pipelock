// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package fileinspect

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
)

var (
	errWeakSignature       = errors.New("unconfirmed zlib header")
	errExpansionLimit      = errors.New("compressed content exceeds the inspection limit")
	errMetadataEntryBudget = errors.New("metadata entry budget exceeded")
)

func (w *walk) limit(message string) error {
	w.limited = true
	return errors.New(message)
}

func (w *walk) extract(data []byte, kind string, depth int) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	// Give weak zlib headers a bounded confirmation read even at the depth
	// limit, so a mere header coincidence cannot trigger a refusal.
	if depth >= w.limits.MaxDepth && kind != kindZlib {
		return w.limit("nested archive exceeds extraction depth budget")
	}
	source := bytes.NewReader(data)
	input := &contextBytes{walk: w, source: source}
	switch kind {
	case kindZIP:
		return w.archive(data, depth)
	case kindGzip:
		return w.gzip(input, depth)
	case kindZlib:
		return w.zlib(input, depth)
	case kindBzip2:
		return w.stream(bzip2.NewReader(input), depth)
	case kindTar:
		return w.tar(data, input, depth)
	default:
		if depth > 0 {
			return fmt.Errorf("embedded %s format has no upload reader", kind)
		}
		return fmt.Errorf("format has no upload reader")
	}
}

// The codecs use ReadByte to avoid reading into a following member or tail.
// Check cancellation even when the standard library is consuming metadata.
type contextBytes struct {
	walk   *walk
	source *bytes.Reader
}

func (r *contextBytes) Read(p []byte) (int, error) {
	if err := r.walk.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.Read(p)
}

func (r *contextBytes) ReadByte() (byte, error) {
	if err := r.walk.ctx.Err(); err != nil {
		return 0, err
	}
	return r.source.ReadByte()
}

func (w *walk) read(r io.Reader) ([]byte, error) {
	limit := int64(min(w.remaining, math.MaxInt64-1)) + 1
	data, err := io.ReadAll(io.LimitReader(&contextReader{w.ctx, r}, limit))
	if len(data) > w.remaining {
		data = data[:w.remaining]
		w.limited = true
		if err == nil {
			err = errExpansionLimit
		} else {
			err = fmt.Errorf("%w: %w", errExpansionLimit, err)
		}
	}
	w.remaining -= len(data)
	return data, err
}

func (w *walk) metadata(values ...string) error {
	for _, value := range values {
		if len(value) > w.remaining {
			w.result.Texts = append(w.result.Texts, value[:w.remaining])
			w.remaining = 0
			return w.limit("compressed content exceeds the inspection limit")
		}
		w.remaining -= len(value)
		w.result.Texts = append(w.result.Texts, value)
	}
	return nil
}

func (w *walk) addStream(data []byte, depth int) error {
	if len(data) == 0 {
		return nil
	}
	if w.recurse {
		if kind := Kind(data); kind != "" {
			before := len(w.result.Texts)
			err := w.extract(data, kind, depth+1)
			weak := errors.Is(err, errWeakSignature)
			// An unconfirmed zlib view supplements, never replaces, the bytes.
			if weak || len(w.result.Texts) == before {
				w.result.Texts = append(w.result.Texts, string(data))
			}
			if !weak {
				return err
			}
			return nil
		}
	}
	w.result.Texts = append(w.result.Texts, string(data))
	return nil
}

func (w *walk) stream(reader io.Reader, depth int) error {
	data, err := w.read(reader)
	nestedErr := w.addStream(data, depth)
	if err != nil {
		return fmt.Errorf("reading compressed stream: %w", err)
	}
	return nestedErr
}

func (w *walk) gzip(input *contextBytes, depth int) error {
	reader, err := gzip.NewReader(input)
	if err != nil {
		return fmt.Errorf("reading gzip header: %w", err)
	}
	defer func() { _ = reader.Close() }()
	var combined []byte
	for {
		if err := w.useEntry(); err != nil {
			_ = w.addStream(combined, depth)
			return err
		}
		reader.Multistream(false)
		if err := w.metadata(reader.Name, reader.Comment, string(reader.Extra)); err != nil {
			_ = w.addStream(combined, depth)
			return err
		}
		data, readErr := w.read(reader)
		combined = append(combined, data...)
		if readErr != nil {
			_ = w.addStream(combined, depth)
			return fmt.Errorf("reading gzip member: %w", readErr)
		}
		if input.source.Len() == 0 {
			return w.addStream(combined, depth)
		}
		if err := reader.Reset(input); err != nil {
			_ = w.addStream(combined, depth)
			return fmt.Errorf("reading subsequent gzip header: %w", err)
		}
	}
}

func (w *walk) zlib(input *contextBytes, depth int) error {
	reader, err := zlib.NewReader(input)
	if err != nil {
		if ctxErr := w.ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return errWeakSignature
	}
	defer func() { _ = reader.Close() }()
	wasLimited := w.limited
	data, err := w.read(reader)
	if err != nil && !errors.Is(err, errExpansionLimit) {
		w.limited = wasLimited
		if ctxErr := w.ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		// An unconfirmed header cannot refuse content, but a receiver can
		// still accept a stream that ends early or fails its checksum. Keep
		// any recovered bytes as an additional view for the content scanners.
		if len(data) > 0 {
			w.result.Texts = append(w.result.Texts, string(data))
		}
		return errWeakSignature
	}
	if depth >= w.limits.MaxDepth {
		if len(data) > 0 {
			w.result.Texts = append(w.result.Texts, string(data))
		}
		return w.limit("nested archive exceeds extraction depth budget")
	}
	nestedErr := w.addStream(data, depth)
	if err != nil {
		return err
	}
	if input.source.Len() > 0 {
		return fmt.Errorf("zlib stream has trailing data")
	}
	return nestedErr
}

func (w *walk) useEntry() error {
	if w.entries <= 0 {
		w.entryLimited = true
		return w.limit("compressed content exceeds the inspection limit")
	}
	w.entries--
	return nil
}

func (w *walk) tar(data []byte, input *contextBytes, depth int) error {
	// Next may consume hidden PAX/GNU records and padding before returning
	// an entry. Bound the raw read and charge all such bytes to this walk.
	raw := &io.LimitedReader{R: input}
	reader := tar.NewReader(raw)
	var firstErr error
	for {
		start := len(data) - input.source.Len()
		limit := int64(min(w.remaining, math.MaxInt64-1)) + 1
		raw.N = limit
		header, err := reader.Next()
		after := len(data) - input.source.Len()
		used := int(limit - raw.N)
		w.remaining -= min(w.remaining, used)
		if raw.N == 0 {
			return w.limit("tar metadata exceeds the inspection limit")
		}
		aligned := ((start + 511) / 512) * 512
		if aligned >= 0 && after >= aligned && after <= len(data) && tarRegionHasGlobalPAXSize(data[aligned:after]) {
			return errors.New("tar archive contains unsupported global PAX size record")
		}
		if errors.Is(err, io.EOF) {
			if input.source.Len() > 0 {
				tail, err := w.read(input)
				if err != nil {
					return err
				}
				for _, b := range tail {
					if b != 0 {
						return fmt.Errorf("tar stream has trailing data")
					}
				}
			}
			return firstErr
		}
		if err != nil {
			return fmt.Errorf("reading tar header: %w", err)
		}
		if err := w.useEntry(); err != nil {
			return err
		}
		// Header text occupies raw bytes already charged above.
		w.result.Texts = append(w.result.Texts, header.Name, header.Linkname, header.Uname, header.Gname)
		keys := make([]string, 0, len(header.PAXRecords))
		for key := range header.PAXRecords {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			w.result.Texts = append(w.result.Texts, key, header.PAXRecords[key])
		}
		// The logical read is separately limited because sparse entries can
		// expand from fewer physical bytes. Charge the logical bytes once.
		raw.N = int64(min(w.remaining, math.MaxInt64-1)) + 1
		// POSIX ustar: an unrecognized typeflag is extracted as a regular
		// file, and contiguous files carry data. The reader yields no bytes
		// for header-only types, so every entry's data is read.
		data, err := w.read(reader)
		if nestedErr := w.addStream(data, depth); nestedErr != nil && firstErr == nil {
			firstErr = nestedErr
		}
		if err != nil {
			return fmt.Errorf("reading tar member: %w", err)
		}
	}
}

// Go's archive/tar does not apply a global PAX size record (type 'g') to later
// entries, so a standard receiver can extract bytes that Go skips as padding.
// Walk the header blocks just consumed by Next and reject any global PAX header
// that sets "size" or carries an unparseable payload.
func tarRegionHasGlobalPAXSize(region []byte) bool {
	const blockSize = 512
	for off := 0; off+blockSize <= len(region); {
		hdr := region[off : off+blockSize]
		allZero := true
		for _, b := range hdr {
			if b != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			break
		}
		size, ok := parseTarHeaderSize(hdr[124:136])
		payloadStart := off + blockSize
		if hdr[156] == tar.TypeXGlobalHeader {
			if !ok || size < 0 || size > len(region)-payloadStart {
				return true
			}
			if paxPayloadSetsKey(region[payloadStart:payloadStart+size], "size") {
				return true
			}
		}
		if !ok || size < 0 || size > len(region)-payloadStart {
			break
		}
		rem := len(region) - payloadStart
		padded := ((size + blockSize - 1) / blockSize) * blockSize
		if padded < size || padded > rem {
			break
		}
		nextOff := payloadStart + padded
		if nextOff <= off || nextOff > len(region) {
			break
		}
		off = nextOff
	}
	return false
}

func parseTarHeaderSize(field []byte) (int, bool) {
	if len(field) == 0 {
		return 0, false
	}
	// GNU base-256 big-endian encoding when high bit is set.
	if field[0]&0x80 != 0 {
		if field[0]&0x40 != 0 {
			return 0, false // negative size
		}
		maxInt := uint64(math.MaxInt)
		n := uint64(field[0] & 0x3f)
		for _, b := range field[1:] {
			if n > maxInt>>8 {
				return 0, false
			}
			n = (n << 8) | uint64(b)
			if n > maxInt {
				return 0, false
			}
		}
		return int(n), true
	}
	s := strings.Trim(string(field), " \x00")
	if s == "" {
		return 0, true
	}
	v, err := strconv.ParseInt(s, 8, 0)
	if err != nil || v < 0 || v > math.MaxInt {
		return 0, false
	}
	return int(v), true
}

func paxPayloadSetsKey(payload []byte, target string) bool {
	for len(payload) > 0 {
		sp := bytes.IndexByte(payload, ' ')
		if sp <= 0 {
			return true // malformed PAX record: fail closed
		}
		recLen, err := strconv.Atoi(string(payload[:sp]))
		if err != nil || recLen <= sp+1 || recLen > len(payload) {
			return true
		}
		record := payload[sp+1 : recLen]
		if len(record) == 0 || record[len(record)-1] != '\n' {
			return true
		}
		kv := record[:len(record)-1]
		eq := bytes.IndexByte(kv, '=')
		if eq <= 0 {
			return true
		}
		if string(kv[:eq]) == target {
			return true
		}
		payload = payload[recLen:]
	}
	return false
}
