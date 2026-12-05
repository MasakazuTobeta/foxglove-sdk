package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"
)

const (
	textFrame   = 1
	binaryFrame = 2
	controlMax  = 16 * 1024
	serverMax   = 256 * 1024
	maxExactMS  = 1<<53 - 1
)

var epoch = time.Now()

func clockMS() float64 { return float64(time.Since(epoch)) / float64(time.Millisecond) }

func readFrame(r io.Reader, cap int) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if (h[0] != textFrame && h[0] != binaryFrame) || n == 0 || n > uint32(cap) {
		return 0, nil, errors.New("invalid frame")
	}
	data := make([]byte, n)
	_, err := io.ReadFull(r, data)
	return h[0], data, err
}
func writeFrame(w io.Writer, kind byte, data []byte) error {
	if len(data) == 0 || len(data) > serverMax {
		return errors.New("invalid outbound frame")
	}
	frame := make([]byte, 5+len(data))
	frame[0] = kind
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(data)))
	copy(frame[5:], data)
	n, err := w.Write(frame)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}
func object(data []byte) (map[string]json.RawMessage, bool) {
	var value map[string]json.RawMessage
	if err := json.Unmarshal(data, &value); err != nil || value == nil {
		return nil, false
	}
	return value, true
}
func field[T comparable](value json.RawMessage, expected T) bool {
	var got T
	return json.Unmarshal(value, &got) == nil && got == expected
}
func authenticate(data []byte, secret string) bool {
	fields, ok := object(data)
	var token string
	return ok && len(fields) == 2 && field(fields["op"], "wt_auth") && json.Unmarshal(fields["token"], &token) == nil &&
		subtle.ConstantTimeCompare([]byte(token), []byte(secret)) == 1
}

// Validate control operations before forwarding their original JSON bytes.
func control(data []byte, advertised bool) (bool, bool) {
	value, ok := object(data)
	if !ok {
		return advertised, false
	}
	switch {
	case field(value["op"], "subscribe"), field(value["op"], "unsubscribe"):
		key := "subscriptions"
		if field(value["op"], "unsubscribe") {
			key = "subscriptionIds"
		}
		var entries []json.RawMessage
		return advertised, len(value) == 2 && json.Unmarshal(value[key], &entries) == nil && len(entries) > 0 && len(entries) <= 16
	case field(value["op"], "advertise"):
		var channels []map[string]json.RawMessage
		if advertised || len(value) != 2 || json.Unmarshal(value["channels"], &channels) != nil || len(channels) != 1 {
			return advertised, false
		}
		c := channels[0]
		valid := len(c) == 4 && field(c["id"], 1) && field(c["topic"], "/bench/command") && field(c["encoding"], "cdr") && field(c["schemaName"], "std_msgs/msg/String")
		return valid, valid
	case field(value["op"], "unadvertise"):
		var ids []uint32
		valid := advertised && len(value) == 2 && json.Unmarshal(value["channelIds"], &ids) == nil && len(ids) == 1 && ids[0] == 1
		return advertised && !valid, valid
	default:
		return advertised, false
	}
}

// Accept only the synthetic String workload. Preserve the complete Foxglove message on handoff.
func syntheticCDR(msg []byte) bool {
	if len(msg) < 15 || len(msg) > 32 || msg[0] != 1 || binary.LittleEndian.Uint32(msg[1:5]) != 1 {
		return false
	}
	data := msg[5:]
	if !bytes.Equal(data[:2], []byte{0, 1}) {
		return false
	}
	length := int(binary.LittleEndian.Uint32(data[4:8]))
	if length < 2 || length > 5 || 8+length > len(data) || data[8+length-1] != 0 {
		return false
	}
	for _, pad := range data[8+length:] {
		if pad != 0 {
			return false
		}
	}
	value := data[8 : 8+length-1]
	if bytes.Equal(value, []byte("go")) {
		return true
	}
	if value[0] == '0' {
		return false
	}
	number := 0
	for _, digit := range value {
		if digit < '0' || digit > '9' {
			return false
		}
		number = number*10 + int(digit-'0')
	}
	return number >= 1 && number <= 300
}

func command(packet []byte, last uint32, now float64) (uint32, float64, []byte, bool) {
	if len(packet) < 14 || packet[0] != 0x43 || packet[1] != 4 {
		return 0, 0, nil, false
	}
	seq, due := binary.BigEndian.Uint32(packet[2:6]), binary.BigEndian.Uint64(packet[6:14])
	expires := float64(due)
	if seq <= last || due > maxExactMS || expires <= now || expires-now > 100 || !syntheticCDR(packet[14:]) {
		return 0, 0, nil, false
	}
	return seq, expires, packet[14:], true
}

func clockReply(data []byte) []byte {
	value, ok := object(data)
	if !ok || len(value) != 2 || !field(value["op"], "clock") {
		return nil
	}
	var id uint32
	if json.Unmarshal(value["id"], &id) != nil || id == 0 {
		return nil
	}
	return []byte(`{"op":"clock","id":` + strconv.FormatUint(uint64(id), 10) + `,"clock_ms":` + strconv.FormatUint(uint64(clockMS()), 10) + `}`)
}
