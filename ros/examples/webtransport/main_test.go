package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

const advertise = "{\"op\":\"advertise\",\"channels\":[{\"id\":1,\"topic\":\"/bench/command\",\"encoding\":\"cdr\",\"schemaName\":\"std_msgs/msg/String\"}]}"
const subscribe = "{\"op\":\"subscribe\",\"subscriptions\":[{\"id\":5,\"channelId\":2}]}"

func cdr(data string) []byte {
	msg := make([]byte, 14+len(data))
	msg[0], msg[1], msg[6] = 1, 1, 1
	binary.LittleEndian.PutUint32(msg[9:], uint32(len(data)+1))
	copy(msg[13:], data)
	return msg
}
func intent(seq uint32, due uint64, msg []byte) []byte {
	data := make([]byte, 14+len(msg))
	data[0], data[1] = 0x43, 4
	binary.BigEndian.PutUint32(data[2:], seq)
	binary.BigEndian.PutUint64(data[6:], due)
	copy(data[14:], msg)
	return data
}

func TestControlAndDatagramValidation(t *testing.T) {
	before, ok := control([]byte(advertise), false)
	if !before || !ok {
		t.Fatal("valid advertisement denied")
	}
	if _, ok := control([]byte(advertise), true); ok {
		t.Fatal("duplicate advertisement")
	}
	if _, ok := control([]byte(strings.Replace(advertise, "/bench/command", "/cmd_vel", 1)), false); ok {
		t.Fatal("wrong topic")
	}
	if _, ok := control([]byte(strings.Replace(advertise, "\"cdr\"", "\"json\"", 1)), false); ok {
		t.Fatal("wrong encoding")
	}
	if _, ok := control([]byte(subscribe), false); !ok {
		t.Fatal("subscribe denied")
	}
	if next, ok := control([]byte("{\"op\":\"unadvertise\",\"channelIds\":[1]}"), true); next || !ok {
		t.Fatal("unadvertise did not close channel")
	}
	p := cdr("42")
	a, b, msg, ok := command(intent(5, 110, p), 4, 10)
	if !ok || a != 5 || b != 110 || !bytes.Equal(msg, p) {
		t.Fatal("valid command denied")
	}
	for _, element := range []struct {
		p    []byte
		last uint32
		now  float64
	}{
		{intent(5, 110, p), 5, 10}, {intent(5, 10, p), 4, 10}, {intent(5, 111, p), 4, 10},
		{intent(5, 110, cdr("/cmd_vel")), 4, 10}, {intent(5, 110, cdr("301")), 4, 10},
		{intent(5, 110, cdr("01")), 4, 10}, {intent(5, 110, cdr("1"))[:14], 4, 10},
	} {
		if _, _, _, ok := command(element.p, element.last, element.now); ok {
			t.Fatal("bad command passed")
		}
	}
	var data bytes.Buffer
	if err := writeFrame(&data, 1, []byte("ok")); err != nil {
		t.Fatal(err)
	}
	kind, msg, err := readFrame(&data, 2)
	if err != nil || kind != 1 || string(msg) != "ok" {
		t.Fatal(kind, string(msg), err)
	}
	if _, _, err = readFrame(bytes.NewReader([]byte{1, 0, 0, 0, 3}), 2); err == nil {
		t.Fatal("oversize accepted")
	}
}

func TestNativeWebTransportCarriesOriginalFoxgloveFrames(t *testing.T) {
	for _, protocol := range []string{"foxglove.sdk.v1", "foxglove.websocket.v1"} {
		t.Run(protocol, func(t *testing.T) { testNativeWebTransport(t, protocol) })
	}
}

func testNativeWebTransport(t *testing.T, protocol string) {
	t.Helper()
	ws := websocket.Upgrader{Subprotocols: []string{protocol}}
	messages := make(chan struct {
		kind    int
		payload []byte
	}, 8)
	wsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.WriteMessage(websocket.TextMessage, []byte("{\"op\":\"serverInfo\"}"))
		_ = conn.WriteMessage(websocket.BinaryMessage, []byte{1, 7, 8, 9})
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			messages <- struct {
				kind    int
				payload []byte
			}{kind, data}
		}
	}))
	defer wsServer.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	mux := http.NewServeMux()
	server := &webtransport.Server{H3: &http3.Server{Handler: mux, TLSConfig: &tls.Config{
		NextProtos: []string{http3.NextProtoH3}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}}, CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "https://bench.test" }}
	secret := strings.Repeat("a", 64)
	mux.HandleFunc("/wt", func(w http.ResponseWriter, r *http.Request) {
		s, err := server.Upgrade(w, r)
		if err != nil {
			http.Error(w, "upgrade", 400)
			return
		}
		defer s.CloseWithError(0, "")
		_ = serve(s, config{token: secret, upstream: "ws" + strings.TrimPrefix(wsServer.URL, "http")})
	})
	go server.Serve(packet)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := &webtransport.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	defer client.Close()
	_, s, err := client.Dial(ctx, "https://"+packet.LocalAddr().String()+"/wt", http.Header{"Origin": {"https://bench.test"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.CloseWithError(0, "")
	stream, err := s.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = stream.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	auth, _ := json.Marshal(map[string]string{"op": "wt_auth", "token": secret})
	if err = writeFrame(stream, textFrame, auth); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		kind    byte
		payload []byte
	}{{1, []byte("{\"op\":\"wt_ready\"}")}, {1, []byte("{\"op\":\"serverInfo\"}")}, {2, []byte{1, 7, 8, 9}}} {
		k, p, err := readFrame(stream, serverMax)
		if err != nil || k != want.kind || !bytes.Equal(p, want.payload) {
			t.Fatal(k, p, err)
		}
	}
	wait := func(kind int, want []byte) {
		t.Helper()
		select {
		case got := <-messages:
			if got.kind != kind || !bytes.Equal(got.payload, want) {
				t.Fatal(got)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if err = writeFrame(stream, textFrame, []byte(advertise)); err != nil {
		t.Fatal(err)
	}
	wait(websocket.TextMessage, []byte(advertise))
	if err = writeFrame(stream, textFrame, []byte(subscribe)); err != nil {
		t.Fatal(err)
	}
	wait(websocket.TextMessage, []byte(subscribe))
	if err = s.SendDatagram([]byte("{\"op\":\"clock\",\"id\":1}")); err != nil {
		t.Fatal(err)
	}
	answer, err := s.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	clock, ok := object(answer)
	if !ok || !field(clock["id"], 1) || !field(clock["op"], "clock") {
		t.Fatal(string(answer))
	}
	var at uint64
	if err = json.Unmarshal(clock["clock_ms"], &at); err != nil {
		t.Fatal(err)
	}
	send := func(seq uint32, due uint64, payload []byte) {
		t.Helper()
		if err := s.SendDatagram(intent(seq, due, payload)); err != nil {
			t.Fatal(err)
		}
	}
	send(1, at+99, cdr("1"))
	wait(websocket.BinaryMessage, cdr("1"))
	send(1, uint64(clockMS())+99, cdr("2"))
	send(2, uint64(clockMS()), cdr("2"))
	send(3, uint64(clockMS())+99, cdr("3"))
	wait(websocket.BinaryMessage, cdr("3"))
	if err = writeFrame(stream, binaryFrame, cdr("4")); err != nil && !errorsIsClosed(err) {
		t.Fatal(err)
	}
	if _, _, err = readFrame(stream, serverMax); err == nil {
		t.Fatal("reliable command accepted")
	}
	select {
	case got := <-messages:
		t.Fatal("unexpected upstream", got)
	default:
	}
}

func errorsIsClosed(err error) bool { return err == io.ErrClosedPipe }
