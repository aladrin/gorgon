package qmp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

var (
	ErrRemote    = errors.New("qmp: remote command failed")
	ErrHMPFailed = errors.New("qmp: human-monitor-command reported error")
)

// Greeting captures QEMU's initial QMP banner upon socket connect.
type Greeting struct {
	QMP struct {
		Version struct {
			QEMU struct {
				Major int `json:"major"`
				Minor int `json:"minor"`
				Micro int `json:"micro"`
			} `json:"qemu"`
			Package string `json:"package"`
		} `json:"version"`
		Capabilities []string `json:"capabilities"`
	} `json:"QMP"`
}

// VMStatus reflects `query-status` output.
type VMStatus struct {
	Running    bool   `json:"running"`
	SingleStep bool   `json:"singlestep"`
	Status     string `json:"status"`
}

// DeviceBlockStats aggregates read/write counters returned by `query-blockstats`.
type DeviceBlockStats struct {
	Device          string `json:"device"`
	NodeName        string `json:"node_name,omitempty"`
	ReadBytes       int64  `json:"rd_bytes"`
	WriteBytes      int64  `json:"wr_bytes"`
	ReadOperations  int64  `json:"rd_operations"`
	WriteOperations int64  `json:"wr_operations"`
	FlushOperations int64  `json:"flush_operations"`
}

// Event captures an asynchronous QMP event frame skipped while awaiting a command reply.
type Event struct {
	Name string          `json:"event"`
	Data json.RawMessage `json:"data,omitempty"`
}

// Client manages a serialized QEMU Machine Protocol UNIX-socket session.
type Client struct {
	mu       sync.Mutex
	conn     net.Conn
	reader   *bufio.Reader
	greeting Greeting
	events   []Event
}

type rpcEnvelope struct {
	QMP    json.RawMessage `json:"QMP,omitempty"`
	Return json.RawMessage `json:"return,omitempty"`
	Error  *struct {
		Class string `json:"class"`
		Desc  string `json:"desc"`
	} `json:"error,omitempty"`
	Event string          `json:"event,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// Dial connects to a QEMU `-qmp unix:<sockPath>` socket, retries until ctx expires if socket startup is in progress,
// reads the QMP greeting banner, and completes `qmp_capabilities` negotiation.
func Dial(ctx context.Context, sockPath string) (*Client, error) {
	var d net.Dialer
	var conn net.Conn
	var lastErr error

	for {
		conn, lastErr = d.DialContext(ctx, "unix", sockPath)
		if lastErr == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("qmp: dial %s: %w (last=%v)", sockPath, ctx.Err(), lastErr)
		case <-time.After(25 * time.Millisecond):
		}
	}

	c := &Client{
		conn:   conn,
		reader: bufio.NewReaderSize(conn, 64*1024),
	}
	if err := c.applyDeadline(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}

	line, err := c.reader.ReadBytes('\n')
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("qmp: read greeting: %w", err)
	}
	if err := json.Unmarshal(line, &c.greeting); err != nil || c.greeting.QMP.Version.QEMU.Major == 0 {
		_ = conn.Close()
		return nil, fmt.Errorf("qmp: invalid greeting %q: %v", strings.TrimSpace(string(line)), err)
	}

	if err := c.Execute(ctx, "qmp_capabilities", nil, nil); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("qmp: negotiate qmp_capabilities: %w", err)
	}
	return c, nil
}

// GreetingVersion returns QEMU's major.minor.micro version string reported on connect.
func (c *Client) GreetingVersion() string {
	v := c.greeting.QMP.Version.QEMU
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Micro)
}

// Close closes the underlying UNIX socket.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn = nil
	return err
}

// DrainEvents returns and clears asynchronous QMP events received during prior command executions.
func (c *Client) DrainEvents() []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := append([]Event(nil), c.events...)
	c.events = nil
	return out
}

// Execute sends one QMP command and unmarshals its `return` object into out (if non-nil).
func (c *Client) Execute(ctx context.Context, command string, args any, out any) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.conn == nil {
		return errors.New("qmp: connection closed")
	}
	if err := c.applyDeadline(ctx); err != nil {
		return err
	}
	defer func() {
		_ = c.conn.SetDeadline(time.Time{})
	}()

	req := map[string]any{"execute": command}
	if args != nil {
		req["arguments"] = args
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if _, err := c.conn.Write(payload); err != nil {
		return err
	}

	for {
		line, err := c.reader.ReadBytes('\n')
		if err != nil {
			return err
		}
		var env rpcEnvelope
		if err := json.Unmarshal(line, &env); err != nil {
			return fmt.Errorf("qmp: decode response %q: %w", strings.TrimSpace(string(line)), err)
		}
		if env.Event != "" {
			c.events = append(c.events, Event{Name: env.Event, Data: env.Data})
			continue
		}
		if env.Error != nil {
			return fmt.Errorf("%w: %s (%s): %s", ErrRemote, command, env.Error.Class, env.Error.Desc)
		}
		if env.Return != nil {
			if out != nil {
				if err := json.Unmarshal(env.Return, out); err != nil {
					return err
				}
			}
			return nil
		}
	}
}

// QueryStatus executes `query-status`.
func (c *Client) QueryStatus(ctx context.Context) (VMStatus, error) {
	var st VMStatus
	err := c.Execute(ctx, "query-status", nil, &st)
	return st, err
}

// QueryBlockStats executes `query-blockstats` and returns per-device counters (preferring backing/parent wr_bytes when higher).
func (c *Client) QueryBlockStats(ctx context.Context) ([]DeviceBlockStats, error) {
	type rawCounters struct {
		RdBytes int64 `json:"rd_bytes"`
		WrBytes int64 `json:"wr_bytes"`
		RdOps   int64 `json:"rd_operations"`
		WrOps   int64 `json:"wr_operations"`
		Flushes int64 `json:"flush_operations"`
	}
	type rawNode struct {
		Device   string      `json:"device"`
		QDev     string      `json:"qdev"`
		NodeName string      `json:"node-name"`
		Stats    rawCounters `json:"stats"`
		Parent   *struct {
			NodeName string      `json:"node-name"`
			Stats    rawCounters `json:"stats"`
		} `json:"parent,omitempty"`
	}

	var nodes []rawNode
	if err := c.Execute(ctx, "query-blockstats", nil, &nodes); err != nil {
		return nil, err
	}

	out := make([]DeviceBlockStats, 0, len(nodes))
	for _, n := range nodes {
		name := n.Device
		if name == "" {
			name = n.QDev
		}
		if name == "" {
			name = n.NodeName
		}
		st := n.Stats
		// Under QEMU blockdev trees, physical file write bytes may accumulate on `parent.stats`.
		if n.Parent != nil && n.Parent.Stats.WrBytes > st.WrBytes {
			st.WrBytes = n.Parent.Stats.WrBytes
			st.WrOps = n.Parent.Stats.WrOps
		}
		if n.Parent != nil && n.Parent.Stats.RdBytes > st.RdBytes {
			st.RdBytes = n.Parent.Stats.RdBytes
			st.RdOps = n.Parent.Stats.RdOps
		}
		out = append(out, DeviceBlockStats{
			Device:          name,
			NodeName:        n.NodeName,
			ReadBytes:       st.RdBytes,
			WriteBytes:      st.WrBytes,
			ReadOperations:  st.RdOps,
			WriteOperations: st.WrOps,
			FlushOperations: st.Flushes,
		})
	}
	return out, nil
}

// HumanMonitorCommand runs an HMP command (`savevm`, `loadvm`, `delvm`) and detects HMP error text.
func (c *Client) HumanMonitorCommand(ctx context.Context, cmdLine string) (string, error) {
	var resp string
	err := c.Execute(ctx, "human-monitor-command", map[string]string{"command-line": cmdLine}, &resp)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(resp)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "error:") || strings.HasPrefix(lower, "error while") || strings.Contains(lower, "does not have the requested snapshot") {
		return trimmed, fmt.Errorf("%w (%s): %s", ErrHMPFailed, cmdLine, trimmed)
	}
	return trimmed, nil
}

// SaveVM captures a live VM snapshot (`savevm <tag>`).
func (c *Client) SaveVM(ctx context.Context, tag string) error {
	_, err := c.HumanMonitorCommand(ctx, "savevm "+tag)
	return err
}

// LoadVM restores a live VM snapshot (`loadvm <tag>`).
func (c *Client) LoadVM(ctx context.Context, tag string) error {
	_, err := c.HumanMonitorCommand(ctx, "loadvm "+tag)
	return err
}

// DeleteVM deletes a saved VM snapshot (`delvm <tag>`).
func (c *Client) DeleteVM(ctx context.Context, tag string) error {
	_, err := c.HumanMonitorCommand(ctx, "delvm "+tag)
	return err
}

// SystemPowerdown sends an ACPI power button press (`system_powerdown`).
func (c *Client) SystemPowerdown(ctx context.Context) error {
	return c.Execute(ctx, "system_powerdown", nil, nil)
}

// SystemReset performs a hard VM reset (`system_reset`).
func (c *Client) SystemReset(ctx context.Context) error {
	return c.Execute(ctx, "system_reset", nil, nil)
}

// Quit terminates the QEMU process immediately (`quit`).
func (c *Client) Quit(ctx context.Context) error {
	return c.Execute(ctx, "quit", nil, nil)
}

func (c *Client) applyDeadline(ctx context.Context) error {
	if dl, ok := ctx.Deadline(); ok {
		return c.conn.SetDeadline(dl)
	}
	return c.conn.SetDeadline(time.Now().Add(30 * time.Second))
}
