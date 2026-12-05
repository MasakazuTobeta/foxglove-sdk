package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

// Allow a temporarily blocked video stream to recover without ending the command session.
const streamWriteTimeout = 20 * time.Second

type config struct{ address, cert, key, origin, upstream, token string }

func setting(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
func configuration() (config, error) {
	c := config{address: setting("FXWT_ADDR", "127.0.0.1:17449"), cert: os.Getenv("FXWT_CERT"), key: os.Getenv("FXWT_KEY"),
		origin: os.Getenv("FXWT_ORIGIN"), upstream: setting("FXWT_UPSTREAM", "ws://127.0.0.1:8765/")}
	if c.cert == "" || c.key == "" {
		return c, errors.New("FXWT_CERT and FXWT_KEY required")
	}
	origin, err := url.Parse(c.origin)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || c.origin != "https://"+origin.Host {
		return c, errors.New("invalid FXWT_ORIGIN")
	}
	u, err := url.Parse(c.upstream)
	if err != nil || u.Scheme != "ws" || !net.ParseIP(u.Hostname()).IsLoopback() || u.Port() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return c, errors.New("FXWT_UPSTREAM must be an exact loopback WS endpoint")
	}
	secret, err := os.ReadFile(os.Getenv("FXWT_TOKEN_FILE"))
	if err != nil {
		return c, err
	}
	c.token = strings.TrimSpace(string(secret))
	if len(c.token) != 64 {
		return c, errors.New("invalid FXWT token")
	}
	if _, err := hex.DecodeString(c.token); err != nil {
		return c, errors.New("invalid FXWT token")
	}
	return c, nil
}

type upstream struct {
	conn       *websocket.Conn
	mutex      sync.Mutex
	advertised bool
	last       uint32
}

func (u *upstream) sendControl(data []byte) error {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	next, ok := control(data, u.advertised)
	if !ok {
		return errors.New("control denied")
	}
	if err := u.conn.SetWriteDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		return err
	}
	if err := u.conn.WriteMessage(websocket.TextMessage, data); err != nil {
		return err
	}
	u.advertised = next
	return nil
}
func (u *upstream) sendCommand(data []byte) error {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	seq, due, payload, ok := command(data, u.last, clockMS())
	if !u.advertised || !ok {
		return nil
	}
	u.last = seq
	expiry := epoch.Add(time.Duration(due * float64(time.Millisecond)))
	if !time.Now().Before(expiry) {
		return nil
	}
	if err := u.conn.SetWriteDeadline(minTime(expiry, time.Now().Add(5*time.Millisecond))); err != nil {
		return err
	}
	return u.conn.WriteMessage(websocket.BinaryMessage, payload)
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func serve(s *webtransport.Session, c config) error {
	ctx, cancel := context.WithTimeout(s.Context(), 65*time.Second)
	defer cancel()
	authCtx, abortAuth := context.WithTimeout(ctx, 3*time.Second)
	defer abortAuth()
	stream, err := s.AcceptStream(authCtx)
	if err != nil {
		return err
	}
	if err := stream.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	kind, payload, err := readFrame(stream, 512)
	if err != nil || kind != textFrame || !authenticate(payload, c.token) {
		return errors.New("auth denied")
	}
	abortAuth()
	if err = stream.SetReadDeadline(time.Time{}); err != nil {
		return err
	}
	dialer := websocket.Dialer{HandshakeTimeout: 2 * time.Second, Subprotocols: []string{"foxglove.sdk.v1", "foxglove.websocket.v1"}, ReadBufferSize: 4096, WriteBufferSize: 4096}
	conn, _, err := dialer.DialContext(ctx, c.upstream, nil)
	if err != nil {
		return err
	}
	defer conn.Close()
	if conn.Subprotocol() != "foxglove.sdk.v1" && conn.Subprotocol() != "foxglove.websocket.v1" {
		return errors.New("upstream protocol mismatch")
	}
	conn.SetReadLimit(serverMax)
	u := upstream{conn: conn}
	if err := stream.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	if err := writeFrame(stream, textFrame, []byte("{\"op\":\"wt_ready\"}")); err != nil {
		return err
	}
	errs := make(chan error, 3)
	go func() {
		for {
			kind, msg, err := conn.ReadMessage()
			if err != nil {
				errs <- err
				return
			}
			if err := stream.SetWriteDeadline(time.Now().Add(streamWriteTimeout)); err != nil {
				errs <- err
				return
			}
			if err = writeFrame(stream, byte(kind), msg); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		for {
			kind, msg, err := readFrame(stream, controlMax)
			if err != nil {
				errs <- err
				return
			}
			if kind != textFrame {
				errs <- errors.New("reliable command denied")
				return
			}
			if err = u.sendControl(msg); err != nil {
				errs <- err
				return
			}
		}
	}()
	go func() {
		for {
			packet, err := s.ReceiveDatagram(ctx)
			if err != nil {
				errs <- err
				return
			}
			if len(packet) == 0 || len(packet) > 512 {
				continue
			}
			if packet[0] == 0x43 {
				if err = u.sendCommand(packet); err != nil {
					errs <- err
					return
				}
			} else if reply := clockReply(packet); reply != nil {
				_ = s.SendDatagram(reply)
			}
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-errs:
		return err
	}
}
func run() error {
	c, err := configuration()
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(c.cert, c.key)
	if err != nil {
		return err
	}
	packet, err := net.ListenPacket("udp", c.address)
	if err != nil {
		return err
	}
	defer packet.Close()
	mux := http.NewServeMux()
	h3 := &http3.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert},
		MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}},
		QUICConfig: &quic.Config{MaxIncomingStreams: 4, MaxIncomingUniStreams: 8, HandshakeIdleTimeout: 3 * time.Second, MaxIdleTimeout: 22 * time.Second}}
	server := &webtransport.Server{H3: h3, CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == c.origin }}
	var occupied atomic.Bool
	mux.HandleFunc("/wt", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Header.Get("Origin") != c.origin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !occupied.CompareAndSwap(false, true) {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		defer occupied.Store(false)
		s, err := server.Upgrade(w, r)
		if err != nil {
			http.Error(w, "upgrade rejected", http.StatusBadRequest)
			return
		}
		defer s.CloseWithError(0, "")
		if err := serve(s, c); err != nil && !errors.Is(err, io.EOF) {
			log.Printf("session ended: %v", err)
		}
	})
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	go func() { <-ctx.Done(); _ = server.Close() }()
	log.Printf("WebTransport listening on %s", packet.LocalAddr())
	err = server.Serve(packet)
	if ctx.Err() != nil {
		return nil
	}
	return err
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
