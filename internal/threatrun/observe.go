package threatrun

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"veraxcore/internal/demofixture"
	"veraxcore/internal/model"
	"veraxcore/internal/replay"
)

const (
	loopback           = "127.0.0.1"
	observationTimeout = 3 * time.Second
	bodyLimit          = 4096
)

// Each batch owns both demo listeners. Starting them does not observe either
// entry. Only dispatching a planned step connects to its listener.
type fixtures struct {
	server *http.Server
	tcp    net.Listener
	HTTP   replay.Endpoint `json:"http"`
	TCP    replay.Endpoint `json:"tcp"`
	Debug  bool            `json:"debug_enabled"`
}

func startFixtures() (*fixtures, error) {
	httpListener, err := reserveLoopback()
	if err != nil {
		return nil, fmt.Errorf("start demo HTTP fixture: %w", err)
	}
	tcpListener, err := reserveLoopback()
	if err != nil {
		httpListener.Close()
		return nil, fmt.Errorf("start demo TCP fixture: %w", err)
	}
	demo := &fixtures{
		server: &http.Server{Handler: demofixture.HTTPHandler(true), ReadHeaderTimeout: observationTimeout},
		tcp:    tcpListener,
		HTTP:   replay.Endpoint{Scheme: "http", Host: loopback, Port: httpListener.Addr().(*net.TCPAddr).Port, Method: "GET", Path: "/debug"},
		TCP:    replay.Endpoint{Scheme: "tcp", Host: loopback, Port: tcpListener.Addr().(*net.TCPAddr).Port, Method: "OBSERVE", Path: "reserved-port"},
		Debug:  true,
	}
	go demo.server.Serve(httpListener)
	return demo, nil
}

func reserveLoopback() (*net.TCPListener, error) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	// This ephemeral socket must never be used as the legacy MySQL baseline.
	if listener.Addr().(*net.TCPAddr).Port == 3306 {
		listener.Close()
		return nil, errors.New("OS assigned excluded port 3306 to the demo")
	}
	return listener, nil
}

func (demo *fixtures) close() {
	demo.server.Close()
	demo.tcp.Close()
}

type httpObservation struct {
	BatchID    string             `json:"batch_id"`
	Source     string             `json:"source"`
	Endpoint   replay.Endpoint    `json:"endpoint"`
	ObservedAt time.Time          `json:"observed_at"`
	Peer       string             `json:"peer,omitempty"`
	Headers    http.Header        `json:"headers,omitempty"`
	Wire       []byte             `json:"wire_base64,omitempty"`
	HTTP       replay.HTTPArchive `json:"http"`
	Error      string             `json:"error,omitempty"`
}

func (observation httpObservation) replayRecord(ruleID string, index int) replay.Record {
	return replay.Record{
		Reference: replay.Reference{Source: observation.Source, EvidenceID: observation.BatchID + "-" + observation.Source,
			RawRef: fmt.Sprintf("#/records/%d/http", index)},
		RuleID: ruleID, BatchID: observation.BatchID, ObservedAt: observation.ObservedAt.Format(time.RFC3339Nano),
		Endpoint: observation.Endpoint, HTTP: &observation.HTTP,
	}
}

func observeHTTP(ctx context.Context, id, source string, endpoint replay.Endpoint, fault bool) httpObservation {
	observation := httpObservation{BatchID: id, Source: source, Endpoint: endpoint}
	address := endpointAddress(endpoint)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/debug", nil)
	if err != nil {
		observation.finish(ctx, err)
		return observation
	}
	request.Close = true
	if source == SourceHTTPWire {
		err = readHTTPWire(ctx, address, request, &observation)
	} else {
		trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
			observation.Peer = info.Conn.RemoteAddr().String()
		}}
		request = request.WithContext(httptrace.WithClientTrace(ctx, trace))
		transport := &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", address)
			},
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192,
		}
		// RoundTrip performs a single request and never follows redirects.
		response, requestErr := transport.RoundTrip(request)
		err = requestErr
		if err == nil {
			err = observation.capture(response)
		}
	}
	if err == nil && fault {
		err = errors.New("injected http_wire collection failure after response capture")
	}
	observation.finish(ctx, err)
	return observation
}

func readHTTPWire(ctx context.Context, address string, request *http.Request, observation *httpObservation) error {
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return err
	}
	defer connection.Close()
	deadline, _ := ctx.Deadline()
	if err := connection.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { connection.Close() })
	defer stop()
	observation.Peer = connection.RemoteAddr().String()
	if err := request.Write(connection); err != nil {
		return err
	}
	var wire bytes.Buffer
	defer func() { observation.Wire = wire.Bytes() }()
	response, err := http.ReadResponse(bufio.NewReader(io.TeeReader(io.LimitReader(connection, 65536), &wire)), request)
	if err != nil {
		return err
	}
	return observation.capture(response)
}

func (observation *httpObservation) capture(response *http.Response) error {
	defer response.Body.Close()
	observation.Headers = response.Header
	observation.HTTP.StatusCode = response.StatusCode
	redirected := false
	observation.HTTP.Redirected = &redirected
	raw, err := io.ReadAll(io.LimitReader(response.Body, bodyLimit+1))
	if len(raw) > bodyLimit {
		raw = raw[:bodyLimit]
		err = errors.New("demo response exceeded the body limit")
	}
	body := string(raw)
	observation.HTTP.Body = &body
	observation.HTTP.BodyComplete = err == nil
	return err
}

func (observation *httpObservation) finish(ctx context.Context, err error) {
	observation.ObservedAt = time.Now().UTC()
	observation.HTTP.ExecutionStatus = executionStatus(ctx, err)
	if err != nil {
		observation.Error = err.Error()
	}
}

type tcpObservation struct {
	BatchID  string          `json:"batch_id"`
	Endpoint replay.Endpoint `json:"endpoint"`
	Peer     string          `json:"peer,omitempty"`
	Scan     model.PortScan  `json:"observation"`
}

func observeTCP(ctx context.Context, id string, endpoint replay.Endpoint) tcpObservation {
	run := model.ToolRun{Tool: SourceTCP, StartedAt: time.Now().UTC()}
	observation := tcpObservation{BatchID: id, Endpoint: endpoint}
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp4", endpointAddress(endpoint))
	state := ""
	switch {
	case err == nil:
		observation.Peer = connection.RemoteAddr().String()
		connection.Close()
		state = "open"
	case errors.Is(err, syscall.ECONNREFUSED), runtime.GOOS == "windows" && errors.Is(err, windowsConnectionRefused):
		state = "closed"
		run.Stderr = err.Error()
	}
	if state != "" {
		observation.Scan.Ports = []model.PortFact{{Host: endpoint.Host, Protocol: "tcp", Port: endpoint.Port, State: state}}
		run.Status = model.ExecutionSuccess
	} else {
		run.Status, run.Error = executionStatus(ctx, err), err.Error()
	}
	run.FinishedAt = time.Now().UTC()
	observation.Scan.Execution = run
	return observation
}

const windowsConnectionRefused syscall.Errno = 10061 // WSAECONNREFUSED

func executionStatus(ctx context.Context, err error) model.ExecutionStatus {
	var timeout net.Error
	switch {
	case err == nil:
		return model.ExecutionSuccess
	case errors.Is(ctx.Err(), context.Canceled):
		return model.ExecutionCanceled
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &timeout) && timeout.Timeout():
		return model.ExecutionTimeout
	default:
		return model.ExecutionFailed
	}
}

func endpointAddress(endpoint replay.Endpoint) string {
	return net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port))
}
