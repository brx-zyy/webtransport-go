package webtransport_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/quic-go/webtransport-go"
	"github.com/stretchr/testify/require"
)

// TestWT1PeerOmittingFlowControlSettingsCanExceedConfiguredLimit is a
// loopback integration regression test. The client deliberately omits the
// optional WebTransport flow-control SETTINGS while opening more streams than
// the server's configured MaxIncomingStreams value.
func TestWT1PeerOmittingFlowControlSettingsCanExceedConfiguredLimit(t *testing.T) {
	const configuredLimit = 2
	s := webtransport.Server{
		H3:     &http3.Server{TLSConfig: webtransport.TLSConf},
		Config: &webtransport.Config{MaxIncomingStreams: configuredLimit, MaxIncomingData: 4},
	}
	defer s.Close()

	sessionCh := make(chan *webtransport.Session, 1)
	s.H3.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := s.Upgrade(w, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sessionCh <- session
	})

	udpConn, err := net.ListenUDP("udp", nil)
	require.NoError(t, err)
	defer udpConn.Close()
	webtransport.ConfigureHTTP3Server(s.H3)
	go s.Serve(udpConn)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	addr := fmt.Sprintf("localhost:%d", udpConn.LocalAddr().(*net.UDPAddr).Port)
	qconf := &quic.Config{
		EnableDatagrams:                  true,
		EnableStreamResetPartialDelivery: true,
		RequireStreamCreditRelease:       true,
	}
	qconn, err := quic.DialAddr(ctx, addr,
		&tls.Config{RootCAs: webtransport.CertPool, NextProtos: []string{http3.NextProtoH3}},
		qconf,
	)
	require.NoError(t, err)
	defer qconn.CloseWithError(0, "")

	// The HTTP/3 client advertises WebTransport support and datagrams, but no
	// SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI / UNI / MAX_DATA extension values.
	tr := &http3.Transport{EnableDatagrams: true}
	defer tr.Close()
	h3conn := tr.NewClientConn(qconn)
	url := fmt.Sprintf("https://%s/webtransport", addr)
	request, err := h3conn.OpenRequestStream(ctx)
	require.NoError(t, err)
	require.NoError(t, request.SendRequestHeader(webtransport.NewWebTransportRequest(t, url)))
	response, err := request.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)

	var session *webtransport.Session
	select {
	case session = <-sessionCh:
	case <-ctx.Done():
		t.Fatal("server did not establish WebTransport session")
	}
	defer session.CloseWithError(0, "test complete")

	// The request stream ID is the WebTransport session ID.
	sessionID := uint64(request.StreamID())
	for i := range configuredLimit + 1 {
		stream, err := qconn.OpenStreamSync(ctx)
		require.NoError(t, err)
		payload := quicvarint.Append(nil, 0x41) // WEBTRANSPORT_STREAM frame type
		payload = quicvarint.Append(payload, sessionID)
		if i == 0 {
			payload = append(payload, []byte("12345")...) // exceeds configured 4-byte session data limit
		} else {
			payload = append(payload, byte('A'+i))
		}
		_, err = stream.Write(payload)
		require.NoError(t, err)
		require.NoError(t, stream.Close())
	}

	// If flow control were active, the third stream would exceed the stream limit.
	// The first stream also sends 5 bytes against the configured 4-byte data limit.
	var totalData int
	var largestStream int
	for i := range configuredLimit + 1 {
		acceptCtx, acceptCancel := context.WithTimeout(ctx, 2*time.Second)
		stream, err := session.AcceptStream(acceptCtx)
		acceptCancel()
		require.NoError(t, err, "stream %d should be accepted despite configured limit %d", i+1, configuredLimit)
		data, err := io.ReadAll(stream)
		require.NoError(t, err)
		totalData += len(data)
		if len(data) > largestStream {
			largestStream = len(data)
		}
		require.NoError(t, stream.Close())
	}
	require.GreaterOrEqual(t, largestStream, 5, "one peer stream must exceed configured MaxIncomingData=4")
	require.GreaterOrEqual(t, totalData, 7)
}

// TestWT2RemoteCloseReasonIsReturnedUnsanitized exercises WT_CLOSE_SESSION over
// a real loopback WebTransport connection. It verifies that CR/LF supplied by
// the peer reaches the application as SessionError text. This is NOT proof
// that the library itself writes that text to a log.
func TestWT2RemoteCloseReasonIsReturnedUnsanitized(t *testing.T) {
	s := webtransport.Server{H3: &http3.Server{TLSConfig: webtransport.TLSConf}}
	defer s.Close()

	sessionCh := make(chan *webtransport.Session, 1)
	s.H3.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := s.Upgrade(w, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		sessionCh <- session
	})

	udpConn, err := net.ListenUDP("udp", nil)
	require.NoError(t, err)
	defer udpConn.Close()
	webtransport.ConfigureHTTP3Server(s.H3)
	go s.Serve(udpConn)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	addr := fmt.Sprintf("localhost:%d", udpConn.LocalAddr().(*net.UDPAddr).Port)
	qconn, err := quic.DialAddr(ctx, addr,
		&tls.Config{RootCAs: webtransport.CertPool, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{EnableDatagrams: true, EnableStreamResetPartialDelivery: true, RequireStreamCreditRelease: true},
	)
	require.NoError(t, err)
	defer qconn.CloseWithError(0, "")

	tr := &http3.Transport{EnableDatagrams: true}
	defer tr.Close()
	h3conn := tr.NewClientConn(qconn)
	request, err := h3conn.OpenRequestStream(ctx)
	require.NoError(t, err)
	url := fmt.Sprintf("https://%s/webtransport", addr)
	require.NoError(t, request.SendRequestHeader(webtransport.NewWebTransportRequest(t, url)))
	response, err := request.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)

	var session *webtransport.Session
	select {
	case session = <-sessionCh:
	case <-ctx.Done():
		t.Fatal("server did not establish WebTransport session")
	}

	const marker = "peer-close\r\nFORGED-ENTRY: marker"
	capsuleBody := make([]byte, 4+len(marker))
	binary.BigEndian.PutUint32(capsuleBody[:4], 42)
	copy(capsuleBody[4:], marker)
	capsule := quicvarint.Append(nil, 0x2843) // WT_CLOSE_SESSION
	capsule = quicvarint.Append(capsule, uint64(len(capsuleBody)))
	capsule = append(capsule, capsuleBody...)
	_, err = request.Write(capsule)
	require.NoError(t, err)

	_, err = session.AcceptStream(ctx)
	require.Error(t, err)
	require.Contains(t, err.Error(), marker)
}

// TestWT1NegotiatedDataLimitDoesNotPreventOverLimitDelivery is a live
// loopback test using a peer that advertises WebTransport flow control but
// deliberately ignores the server's WT_MAX_DATA limit.
func TestWT1NegotiatedDataLimitDoesNotPreventOverLimitDelivery(t *testing.T) {
	const configuredLimit = 4
	s := webtransport.Server{
		H3:     &http3.Server{TLSConfig: webtransport.TLSConf},
		Config: &webtransport.Config{MaxIncomingStreams: 2, MaxIncomingData: configuredLimit},
	}
	defer s.Close()

	sessionCh := make(chan *webtransport.Session, 1)
	peerSettingCh := make(chan uint64, 1)
	s.H3.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := s.Upgrade(w, r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		peerSettingCh <- w.(http3.Settingser).Settings().Other[0x2b61]
		sessionCh <- session
	})

	udpConn, err := net.ListenUDP("udp", nil)
	require.NoError(t, err)
	defer udpConn.Close()
	webtransport.ConfigureHTTP3Server(s.H3)
	go s.Serve(udpConn)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	addr := fmt.Sprintf("localhost:%d", udpConn.LocalAddr().(*net.UDPAddr).Port)
	qconn, err := quic.DialAddr(ctx, addr,
		&tls.Config{RootCAs: webtransport.CertPool, NextProtos: []string{http3.NextProtoH3}},
		&quic.Config{
			EnableDatagrams:                  true,
			EnableStreamResetPartialDelivery: true,
			RequireStreamCreditRelease:       true,
		},
	)
	require.NoError(t, err)
	defer qconn.CloseWithError(0, "")

	// A non-zero SETTINGS_WT_INITIAL_MAX_DATA value from the client negotiates
	// WebTransport session flow control. The malicious peer then ignores WT_MAX_DATA.
	tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			0x2b61: 1, // SETTINGS_WT_INITIAL_MAX_DATA
		},
	}
	defer tr.Close()
	h3conn := tr.NewClientConn(qconn)
	request, err := h3conn.OpenRequestStream(ctx)
	require.NoError(t, err)
	url := fmt.Sprintf("https://%s/webtransport", addr)
	require.NoError(t, request.SendRequestHeader(webtransport.NewWebTransportRequest(t, url)))
	response, err := request.ReadResponse()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, response.StatusCode)

	var session *webtransport.Session
	select {
	case session = <-sessionCh:
	case <-ctx.Done():
		t.Fatal("server did not establish WebTransport session")
	}
	defer session.CloseWithError(0, "test complete")
	require.Equal(t, uint64(1), <-peerSettingCh, "client must have advertised non-zero SETTINGS_WT_INITIAL_MAX_DATA")

	// Open a raw QUIC stream and bypass the client library's cooperative
	// outgoingDataFlowController. The server's negotiated limit is 4 bytes.
	stream, err := qconn.OpenStreamSync(ctx)
	require.NoError(t, err)
	payload := quicvarint.Append(nil, 0x41) // WEBTRANSPORT_STREAM frame type
	payload = quicvarint.Append(payload, uint64(request.StreamID()))
	payload = append(payload, []byte("12345")...)
	_, err = stream.Write(payload)
	require.NoError(t, err)
	// Keep the QUIC stream open: final-size accounting otherwise detects the
	// violation before the application accepts and reads the stream.

	recv, err := session.AcceptStream(ctx)
	require.NoError(t, err)
	buf := make([]byte, 64)
	n, readErr := recv.Read(buf)
	// The QUIC read completes before the WebTransport byte counter is checked.
	// Therefore the current read can return the over-limit bytes with no read
	// error; the flow-control callback closes the session immediately afterward.
	require.NoError(t, readErr)
	require.Greater(t, n, configuredLimit,
		"the test must demonstrate delivery beyond negotiated MaxIncomingData")
	require.Equal(t, "12345", string(buf[:n]))

	select {
	case <-session.Context().Done():
		// The over-limit callback must terminate the WebTransport session.
	case <-ctx.Done():
		t.Fatal("session remained open after receiving more than MaxIncomingData")
	}
}
