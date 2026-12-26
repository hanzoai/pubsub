// Copyright 2026 Hanzo AI Inc. All rights reserved.
// Licensed under the Apache License, Version 2.0.

package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"hanzo.ai/ha/lease"
)

// Native hanzod Pure-PQ binary ZAP wire constants (1-to-1 with daemon/src/ha/quasar_zap.rs).
const (
	zapOpLeaseGet        uint16 = 0x40
	zapOpLeaseGetResp    uint16 = 0x41
	zapOpLeaseCreate     uint16 = 0x42
	zapOpLeaseCreateResp uint16 = 0x43
	zapOpLeaseCAS        uint16 = 0x44
	zapOpLeaseCASResp    uint16 = 0x45

	zapLeaseErrOK          uint8 = 0
	zapLeaseErrConflict    uint8 = 1
	zapLeaseErrStaleEpoch  uint8 = 2
	zapLeaseErrInvalidKey  uint8 = 3
	zapLeaseErrUnavailable uint8 = 4
	zapLeaseErrMalformed   uint8 = 5

	zapWireVersion2      uint16 = 2
	zapHeaderSize               = 16
	zapMaxNodeIDLen             = 60
	zapCorrelatedHdrSize        = 8
	zapReqFlagReq        uint32 = 1
	zapReqFlagResp       uint32 = 2
	zapMaxFrameSize             = 4 * 1024 * 1024

	defaultZAPServerName = "hanzo-pq-zap.internal"
)

func isZAPEndpoint(ep string) bool {
	s := strings.ToLower(strings.TrimSpace(ep))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "zap+pq://") || strings.HasPrefix(s, "zap+purepq://") || strings.HasPrefix(s, "zap://") {
		return true
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Port() == "9182" {
			return true
		}
		return false
	}
	// Bare host:port (no HTTP scheme) routes over native Pure-PQ binary ZAP (:9182),
	// except explicit hanzod HTTP (:3690) or /v1/ha paths.
	if strings.Contains(s, "/v1/ha") {
		return false
	}
	if _, port, err := net.SplitHostPort(s); err == nil && port == "3690" {
		return false
	}
	return true
}

func normalizeZAPEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	for _, pfx := range []string{"zap+purepq://", "zap+pq://", "zap://", "https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(ep), pfx) {
			ep = ep[len(pfx):]
			break
		}
	}
	if i := strings.IndexByte(ep, '/'); i >= 0 {
		ep = ep[:i]
	}
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return net.JoinHostPort(ep, "9182")
	}
	if port == "9183" || port == "2379" {
		port = "9182"
	}
	return net.JoinHostPort(host, port)
}

func defaultPubSubZAPNodeID() string {
	host, _ := os.Hostname()
	if strings.TrimSpace(host) != "" {
		return "pubsub-ha-" + strings.TrimSpace(host)
	}
	return "pubsub-ha"
}

type zapLeaseWireResp struct {
	OK      bool
	Exists  bool
	ErrCode uint8
	ModRev  int64
	Value   []byte
	Err     string
}

func (s *HanzodStore) closeZAPConnLocked() {
	if s.zapConn != nil {
		_ = s.zapConn.Close()
		s.zapConn = nil
		s.zapConnAddr = ""
	}
}

func (s *HanzodStore) dialZAPConnLocked(ctx context.Context, addr string) (net.Conn, error) {
	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: s.timeout, KeepAlive: 30 * time.Second},
		Config:    s.zapTLS.Clone(),
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial Pure-PQ ZAP: %w", err)
	}
	_ = conn.SetDeadline(deadline)
	if err := zapWriteLEFrame(conn, zapEncodeNodeIDHandshake(s.nodeID)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write ZAP handshake: %w", err)
	}
	peerHS, err := zapReadLEFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read ZAP handshake: %w", err)
	}
	if _, ok := zapDecodeNodeIDHandshake(peerHS); !ok {
		_ = conn.Close()
		return nil, errors.New("invalid ZAP peer handshake")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (s *HanzodStore) exchangeZAPLocked(ctx context.Context, conn net.Conn, reqOp, expectedRespOp uint16, payload []byte) (zapLeaseWireResp, error) {
	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	corrID := s.corrID.Add(1)
	frame := zapWrapCorrelated(corrID, zapReqFlagReq, zapEncodeRaw(reqOp, payload))
	if err := zapWriteLEFrame(conn, frame); err != nil {
		return zapLeaseWireResp{}, fmt.Errorf("write ZAP lease req 0x%x: %w", reqOp, err)
	}
	for {
		raw, err := zapReadLEFrame(conn)
		if err != nil {
			return zapLeaseWireResp{}, fmt.Errorf("read ZAP lease resp: %w", err)
		}
		gotCorr, flag, inner, ok := zapUnwrapCorrelated(raw)
		if !ok || flag != zapReqFlagResp || gotCorr != corrID {
			continue
		}
		op, rpay, ok := zapDecodeRaw(inner)
		if !ok {
			return zapLeaseWireResp{}, errors.New("malformed ZAP frame")
		}
		if op != expectedRespOp {
			return zapLeaseWireResp{}, fmt.Errorf("unexpected ZAP resp op 0x%x (want 0x%x)", op, expectedRespOp)
		}
		parsed, ok := zapDecodeLeaseResp(rpay)
		if !ok {
			return zapLeaseWireResp{}, errors.New("malformed binary lease resp")
		}
		return parsed, nil
	}
}

// doSingleZAP executes one binary ZAP RPC on a persistent pooled Pure-PQ mTLS
// connection to addr, transparently reconnecting once if a pooled connection
// was closed by the peer or network.
func (s *HanzodStore) doSingleZAP(ctx context.Context, addr string, reqOp, expectedRespOp uint16, payload []byte) (zapLeaseWireResp, error) {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		reused := false
		if s.zapConn == nil || s.zapConnAddr != addr {
			s.closeZAPConnLocked()
			conn, err := s.dialZAPConnLocked(ctx, addr)
			if err != nil {
				return zapLeaseWireResp{}, err
			}
			s.zapConn = conn
			s.zapConnAddr = addr
		} else {
			reused = true
		}

		resp, err := s.exchangeZAPLocked(ctx, s.zapConn, reqOp, expectedRespOp, payload)
		if err == nil {
			return resp, nil
		}
		s.closeZAPConnLocked()
		if !reused || ctx.Err() != nil {
			return zapLeaseWireResp{}, err
		}
	}
	return zapLeaseWireResp{}, errors.New("zap lease rpc failed after reconnect")
}

func (s *HanzodStore) doZAP(ctx context.Context, reqOp, expectedRespOp uint16, payload []byte) (int, hanzodLeaseResponse, error) {
	var lastErr error
	for _, ep := range s.orderedEndpoints() {
		if ctx.Err() != nil {
			return 0, hanzodLeaseResponse{}, ctx.Err()
		}
		addr := normalizeZAPEndpoint(ep)
		resp, err := s.doSingleZAP(ctx, addr, reqOp, expectedRespOp, payload)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", addr, err)
			s.advanceEndpoint()
			continue
		}
		if !resp.OK && resp.ErrCode == zapLeaseErrUnavailable {
			lastErr = fmt.Errorf("%s: unavailable: %s", addr, resp.Err)
			s.advanceEndpoint()
			continue
		}
		out := hanzodLeaseResponse{
			OK:     resp.OK,
			Exists: resp.Exists,
			ModRev: resp.ModRev,
			Value:  json.RawMessage(resp.Value),
			Error:  resp.Err,
		}
		if resp.OK {
			return 200, out, nil
		}
		if resp.ErrCode == zapLeaseErrConflict || resp.ErrCode == zapLeaseErrStaleEpoch {
			return 409, out, nil
		}
		return 400, out, fmt.Errorf("hanzod zap op 0x%x failed (code=%d): %s", reqOp, resp.ErrCode, resp.Err)
	}
	if lastErr == nil {
		lastErr = lease.ErrQuorumLost
	}
	return 0, hanzodLeaseResponse{}, fmt.Errorf("%w: %v", lease.ErrQuorumLost, lastErr)
}

func zapEncodeLeaseGetReq(key string) []byte {
	out := make([]byte, 2+len(key))
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(key)))
	copy(out[2:], key)
	return out
}

func zapEncodeLeaseCreateReq(key, service string, value []byte) []byte {
	out := make([]byte, 2+len(key)+2+len(service)+4+len(value))
	pos := 0
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(key)))
	pos += 2
	copy(out[pos:], key)
	pos += len(key)
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(service)))
	pos += 2
	copy(out[pos:], service)
	pos += len(service)
	binary.LittleEndian.PutUint32(out[pos:pos+4], uint32(len(value)))
	pos += 4
	copy(out[pos:], value)
	return out
}

func zapEncodeLeaseCASReq(key string, expectedModRev int64, service string, value []byte) []byte {
	out := make([]byte, 2+len(key)+8+2+len(service)+4+len(value))
	pos := 0
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(key)))
	pos += 2
	copy(out[pos:], key)
	pos += len(key)
	binary.LittleEndian.PutUint64(out[pos:pos+8], uint64(expectedModRev))
	pos += 8
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(service)))
	pos += 2
	copy(out[pos:], service)
	pos += len(service)
	binary.LittleEndian.PutUint32(out[pos:pos+4], uint32(len(value)))
	pos += 4
	copy(out[pos:], value)
	return out
}

func zapDecodeLeaseResp(raw []byte) (zapLeaseWireResp, bool) {
	if len(raw) < 15 {
		return zapLeaseWireResp{}, false
	}
	okVal := raw[0] != 0
	exists := raw[1] != 0
	errCode := raw[2]
	modRev := int64(binary.LittleEndian.Uint64(raw[3:11]))
	vlen := int(binary.LittleEndian.Uint32(raw[11:15]))
	pos := 15
	if vlen < 0 || len(raw) < pos+vlen+2 {
		return zapLeaseWireResp{}, false
	}
	val := make([]byte, vlen)
	copy(val, raw[pos:pos+vlen])
	pos += vlen
	elen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+elen {
		return zapLeaseWireResp{}, false
	}
	return zapLeaseWireResp{
		OK:      okVal,
		Exists:  exists,
		ErrCode: errCode,
		ModRev:  modRev,
		Value:   val,
		Err:     string(raw[pos : pos+elen]),
	}, true
}

func zapWriteLEFrame(w io.Writer, frame []byte) error {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(frame)
	return err
}

func zapReadLEFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || int(n) > zapMaxFrameSize {
		return nil, fmt.Errorf("invalid ZAP frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func zapEncodeNodeIDHandshake(nodeID string) []byte {
	n := len(nodeID)
	if n > zapMaxNodeIDLen {
		n = zapMaxNodeIDLen
	}
	buf := make([]byte, zapHeaderSize+64)
	copy(buf[0:4], "ZAP\x00")
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint32(buf[8:12], zapHeaderSize)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(buf)))
	copy(buf[zapHeaderSize:zapHeaderSize+n], nodeID[:n])
	binary.LittleEndian.PutUint32(buf[zapHeaderSize+zapMaxNodeIDLen:zapHeaderSize+64], uint32(n))
	return buf
}

func zapDecodeNodeIDHandshake(raw []byte) (string, bool) {
	if len(raw) < zapHeaderSize+64 || string(raw[0:4]) != "ZAP\x00" {
		return "", false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != 1 && ver != zapWireVersion2 {
		return "", false
	}
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize || totalSz > len(raw) || rootOff+64 > totalSz {
		return "", false
	}
	idLen := int(binary.LittleEndian.Uint32(raw[rootOff+zapMaxNodeIDLen : rootOff+64]))
	if idLen == 0 || idLen > zapMaxNodeIDLen {
		return "", false
	}
	return string(raw[rootOff : rootOff+idLen]), true
}

func zapEncodeRaw(op uint16, payload []byte) []byte {
	total := zapHeaderSize + 8 + len(payload)
	buf := make([]byte, total)
	copy(buf[0:4], "ZAP\x00")
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], op<<8)
	binary.LittleEndian.PutUint32(buf[8:12], zapHeaderSize)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))
	if len(payload) > 0 {
		binary.LittleEndian.PutUint32(buf[zapHeaderSize:zapHeaderSize+4], 8)
		binary.LittleEndian.PutUint32(buf[zapHeaderSize+4:zapHeaderSize+8], uint32(len(payload)))
		copy(buf[zapHeaderSize+8:], payload)
	}
	return buf
}

func zapDecodeRaw(raw []byte) (uint16, []byte, bool) {
	if len(raw) < zapHeaderSize+8 || string(raw[0:4]) != "ZAP\x00" {
		return 0, nil, false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != 1 && ver != zapWireVersion2 {
		return 0, nil, false
	}
	flags := binary.LittleEndian.Uint16(raw[6:8])
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize+8 || totalSz > len(raw) || rootOff+8 > totalSz {
		return 0, nil, false
	}
	op := flags >> 8
	relOff := int(int32(binary.LittleEndian.Uint32(raw[rootOff : rootOff+4])))
	length := int(binary.LittleEndian.Uint32(raw[rootOff+4 : rootOff+8]))
	if length == 0 {
		return op, nil, true
	}
	start := rootOff + relOff
	end := start + length
	if start < zapHeaderSize || end > totalSz {
		return 0, nil, false
	}
	out := make([]byte, length)
	copy(out, raw[start:end])
	return op, out, true
}

func zapWrapCorrelated(corrID, flag uint32, zapMsg []byte) []byte {
	out := make([]byte, zapCorrelatedHdrSize+len(zapMsg))
	binary.LittleEndian.PutUint32(out[0:4], corrID)
	binary.LittleEndian.PutUint32(out[4:8], flag)
	copy(out[zapCorrelatedHdrSize:], zapMsg)
	return out
}

func zapUnwrapCorrelated(frame []byte) (uint32, uint32, []byte, bool) {
	if len(frame) < zapCorrelatedHdrSize+zapHeaderSize {
		return 0, 0, nil, false
	}
	flag := binary.LittleEndian.Uint32(frame[4:8])
	if flag != zapReqFlagReq && flag != zapReqFlagResp {
		return 0, 0, nil, false
	}
	if string(frame[8:12]) != "ZAP\x00" {
		return 0, 0, nil, false
	}
	corrID := binary.LittleEndian.Uint32(frame[0:4])
	return corrID, flag, frame[zapCorrelatedHdrSize:], true
}
