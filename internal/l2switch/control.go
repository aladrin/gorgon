package l2switch

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ControlRequest represents one JSON-line command sent to the switch daemon UNIX socket.
type ControlRequest struct {
	Action   string    `json:"action"`
	Network  string    `json:"network,omitempty"`
	MTU      int       `json:"mtu,omitempty"`
	Endpoint string    `json:"endpoint,omitempty"`
	Reset    bool      `json:"reset,omitempty"`
	Path     string    `json:"path,omitempty"`
	Chaos    ChaosRule `json:"chaos,omitempty"`
}

// ControlResponse carries the JSON-line reply from the switch daemon.
type ControlResponse struct {
	OK         bool          `json:"ok"`
	Error      string        `json:"error,omitempty"`
	PID        int           `json:"pid,omitempty"`
	ListenAddr string        `json:"listen_addr,omitempty"`
	Fabrics    []FabricStats `json:"fabrics,omitempty"`
}

// ControlServer exposes a Switch over a UNIX domain control socket.
type ControlServer struct {
	sw       *Switch
	sockPath string
	ln       net.Listener

	mu     sync.Mutex
	closed bool
	done   chan struct{}
}

// StartControlServer binds sockPath (removing any stale socket file first) and serves control RPCs.
func StartControlServer(sw *Switch, sockPath string) (*ControlServer, error) {
	if sw == nil {
		return nil, errors.New("l2switch: nil Switch")
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	srv := &ControlServer{
		sw:       sw,
		sockPath: sockPath,
		ln:       ln,
		done:     make(chan struct{}),
	}
	go srv.acceptLoop()
	return srv, nil
}

// SocketPath returns the bound UNIX control socket path.
func (s *ControlServer) SocketPath() string { return s.sockPath }

// Done returns a channel that closes once the control server stops (including via `shutdown` RPC).
func (s *ControlServer) Done() <-chan struct{} { return s.done }

// Close stops the UNIX control listener, removes sockPath, and closes the underlying Switch.
func (s *ControlServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	_ = s.ln.Close()
	_ = os.Remove(s.sockPath)
	close(s.done)
	s.mu.Unlock()
	return s.sw.Close()
}

func (s *ControlServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *ControlServer) handleConn(conn net.Conn) {
	defer conn.Close()
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var req ControlRequest
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			_ = writeControlResp(conn, ControlResponse{OK: false, Error: err.Error()})
			continue
		}
		resp, shouldShutdown := s.dispatch(req)
		_ = writeControlResp(conn, resp)
		if shouldShutdown {
			go func() { _ = s.Close() }()
			return
		}
	}
}

func (s *ControlServer) dispatch(req ControlRequest) (ControlResponse, bool) {
	switch req.Action {
	case "ping":
		st, _ := s.sw.Stats("", false)
		return ControlResponse{OK: true, PID: os.Getpid(), Fabrics: st}, false

	case "ensure_network":
		f, err := s.sw.EnsureNetwork(req.Network, req.MTU)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}, false
		}
		return ControlResponse{OK: true, ListenAddr: f.SharedListenAddr()}, false

	case "ensure_endpoint":
		f, err := s.sw.EnsureNetwork(req.Network, req.MTU)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}, false
		}
		addr, err := f.EnsureEndpoint(req.Endpoint)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}, false
		}
		return ControlResponse{OK: true, ListenAddr: addr}, false

	case "stats":
		st, err := s.sw.Stats(req.Network, req.Reset)
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}, false
		}
		return ControlResponse{OK: true, PID: os.Getpid(), Fabrics: st}, false

	case "set_chaos":
		f, ok := s.sw.GetNetwork(req.Network)
		if !ok {
			return ControlResponse{OK: false, Error: fmt.Sprintf("unknown network %q", req.Network)}, false
		}
		if err := f.SetChaos(req.Endpoint, req.Chaos); err != nil {
			return ControlResponse{OK: false, Error: err.Error()}, false
		}
		return ControlResponse{OK: true}, false

	case "clear_chaos":
		if req.Network == "" {
			s.sw.ClearAllChaos()
			return ControlResponse{OK: true}, false
		}
		f, ok := s.sw.GetNetwork(req.Network)
		if !ok {
			return ControlResponse{OK: false, Error: fmt.Sprintf("unknown network %q", req.Network)}, false
		}
		f.ClearChaos(req.Endpoint)
		return ControlResponse{OK: true}, false

	case "pcap_start":
		f, ok := s.sw.GetNetwork(req.Network)
		if !ok {
			return ControlResponse{OK: false, Error: fmt.Sprintf("unknown network %q", req.Network)}, false
		}
		if err := f.StartPCAP(req.Path); err != nil {
			return ControlResponse{OK: false, Error: err.Error()}, false
		}
		return ControlResponse{OK: true}, false

	case "pcap_stop":
		f, ok := s.sw.GetNetwork(req.Network)
		if !ok {
			return ControlResponse{OK: false, Error: fmt.Sprintf("unknown network %q", req.Network)}, false
		}
		if err := f.StopPCAP(); err != nil {
			return ControlResponse{OK: false, Error: err.Error()}, false
		}
		return ControlResponse{OK: true}, false

	case "shutdown":
		return ControlResponse{OK: true, PID: os.Getpid()}, true

	default:
		return ControlResponse{OK: false, Error: fmt.Sprintf("unknown control action %q", req.Action)}, false
	}
}

func writeControlResp(w net.Conn, resp ControlResponse) error {
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return writeAll(w, raw)
}

// ControlClient sends commands to a running switch daemon over its UNIX control socket.
type ControlClient struct {
	sockPath string
}

// NewControlClient binds a client handle to sockPath.
func NewControlClient(sockPath string) *ControlClient {
	return &ControlClient{sockPath: sockPath}
}

// Call performs a single request/response RPC over sockPath.
func (c *ControlClient) Call(ctx context.Context, req ControlRequest) (ControlResponse, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.sockPath)
	if err != nil {
		return ControlResponse{}, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}

	raw, err := json.Marshal(req)
	if err != nil {
		return ControlResponse{}, err
	}
	raw = append(raw, '\n')
	if err := writeAll(conn, raw); err != nil {
		return ControlResponse{}, err
	}

	rd := bufio.NewReaderSize(conn, 64*1024)
	line, err := rd.ReadBytes('\n')
	if err != nil {
		return ControlResponse{}, err
	}
	var resp ControlResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return ControlResponse{}, err
	}
	if !resp.OK {
		return resp, fmt.Errorf("l2switch control (%s): %s", req.Action, resp.Error)
	}
	return resp, nil
}

// Ping checks liveness of the switch daemon and returns its PID and fabric list.
func (c *ControlClient) Ping(ctx context.Context) (ControlResponse, error) {
	return c.Call(ctx, ControlRequest{Action: "ping"})
}

// EnsureNetwork ensures network exists with mtu and returns its shared 127.0.0.1:port address.
func (c *ControlClient) EnsureNetwork(ctx context.Context, network string, mtu int) (string, error) {
	resp, err := c.Call(ctx, ControlRequest{Action: "ensure_network", Network: network, MTU: mtu})
	return resp.ListenAddr, err
}

// EnsureEndpoint allocates or fetches a dedicated 127.0.0.1:port for (network, endpoint).
func (c *ControlClient) EnsureEndpoint(ctx context.Context, network, endpoint string, mtu int) (string, error) {
	resp, err := c.Call(ctx, ControlRequest{
		Action:   "ensure_endpoint",
		Network:  network,
		Endpoint: endpoint,
		MTU:      mtu,
	})
	return resp.ListenAddr, err
}

// Stats queries per-network and per-endpoint switch counters.
func (c *ControlClient) Stats(ctx context.Context, network string, reset bool) ([]FabricStats, error) {
	resp, err := c.Call(ctx, ControlRequest{Action: "stats", Network: network, Reset: reset})
	return resp.Fabrics, err
}

// SetChaos installs a fault-injection rule on network (and optional endpoint).
func (c *ControlClient) SetChaos(ctx context.Context, network, endpoint string, rule ChaosRule) error {
	_, err := c.Call(ctx, ControlRequest{
		Action:   "set_chaos",
		Network:  network,
		Endpoint: endpoint,
		Chaos:    rule,
	})
	return err
}

// ClearChaos removes fault-injection rules from (network, endpoint), or all rules when both are empty.
func (c *ControlClient) ClearChaos(ctx context.Context, network, endpoint string) error {
	_, err := c.Call(ctx, ControlRequest{
		Action:   "clear_chaos",
		Network:  network,
		Endpoint: endpoint,
	})
	return err
}

// StartPCAP begins writing switched Ethernet frames on network to path.
func (c *ControlClient) StartPCAP(ctx context.Context, network, path string) error {
	_, err := c.Call(ctx, ControlRequest{Action: "pcap_start", Network: network, Path: path})
	return err
}

// StopPCAP flushes and closes the active libpcap capture on network.
func (c *ControlClient) StopPCAP(ctx context.Context, network string) error {
	_, err := c.Call(ctx, ControlRequest{Action: "pcap_stop", Network: network})
	return err
}

// Shutdown requests graceful termination of the switch daemon.
func (c *ControlClient) Shutdown(ctx context.Context) error {
	_, err := c.Call(ctx, ControlRequest{Action: "shutdown"})
	return err
}
