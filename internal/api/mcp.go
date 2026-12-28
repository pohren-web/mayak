package api

// The MCP endpoint (SPEC M11): /mcp speaks the Model Context Protocol over
// Streamable HTTP (one JSON-RPC message per POST, a JSON answer, no stream),
// so an assistant such as Claude can ask about the fleet. Off unless the
// setting integrations.mcp is on; behind the same authentication as the API
// (an API key as a bearer token or X-API-Key, or a session). Read-only by
// construction: every tool is a GET of an existing API route, dispatched in
// process with the caller's own credentials — the same role and site scope,
// the same strict input. Only find_in_network asks the routers
// (fixed prints that read); the others answer from what Mayak has.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/config"
)

// mcpVersions: the protocol revisions understood; the first is offered when
// a client asks for another.
var mcpVersions = []string{"2025-06-18", "2025-03-26", "2024-11-05"}

type mcpParam struct {
	Name, Type, Help string
	Path             bool // part of the path, not a query parameter
	Required         bool
}

type mcpTool struct {
	Name, Help string
	Path       string // with {name} for a path parameter
	Params     []mcpParam
}

var mcpTools = []mcpTool{
	{Name: "list_sites", Help: "Sites you may see, with their device counts.", Path: "/api/sites"},
	{Name: "list_devices", Help: "Devices you may see with status, version, CPU, RAM, temperature and the last error. Filters are optional.", Path: "/api/devices",
		Params: []mcpParam{{Name: "status", Type: "string", Help: "online, offline, not-accessible, auth-failed, key-changed, other-device, credentials-unreadable, unknown, stale (not polled lately), disabled (paused)"},
			{Name: "site", Type: "string", Help: "a site id, or none"}, {Name: "tag", Type: "string", Help: "a tag"},
			{Name: "q", Type: "string", Help: "text in the name, host or notes"}, {Name: "role", Type: "string", Help: "router, switch or ap"}}},
	{Name: "get_device", Help: "One device in full: interfaces, sensors, BGP, routes, Wi-Fi, LTE, certificates, update state.", Path: "/api/devices/{id}",
		Params: []mcpParam{{Name: "id", Type: "integer", Help: "device id (from list_devices)", Path: true, Required: true}}},
	{Name: "device_state", Help: "A router's own state as last read: free flash memory, clock offset and NTP, DHCP pool use, WireGuard and IPsec tunnels, and (admin keys) the accounts on it.", Path: "/api/devices/{id}/state",
		Params: []mcpParam{{Name: "id", Type: "integer", Help: "device id (from list_devices)", Path: true, Required: true}}},
	{Name: "list_alerts", Help: "Active alerts: thresholds crossed, devices offline.", Path: "/api/alerts",
		Params: []mcpParam{{Name: "device", Type: "integer", Help: "only this device"}}},
	{Name: "security_issues", Help: "Security findings: CVEs, outdated versions, flagged device-mode, open management services (IPv4 and IPv6), old VPN servers, uplinks that may be missing, certificates ending.", Path: "/api/security",
		Params: []mcpParam{{Name: "device", Type: "integer", Help: "only this device"}}},
	{Name: "search_logs", Help: "Router log messages received over syslog, newest first.", Path: "/api/logs",
		Params: []mcpParam{{Name: "device", Type: "integer", Help: "device id"}, {Name: "site", Type: "integer", Help: "site id"},
			{Name: "severity", Type: "string", Help: "e.g. error, warning"}, {Name: "topic", Type: "string", Help: "e.g. system, firewall"},
			{Name: "q", Type: "string", Help: "text in the message"}, {Name: "from", Type: "string", Help: "UTC, YYYY-MM-DD HH:MM:SS"},
			{Name: "to", Type: "string", Help: "UTC, exclusive"}, {Name: "limit", Type: "integer", Help: "at most 1000, default 200"}}},
	{Name: "device_metrics", Help: "History of one metric of a device (cpu, memory, temperature, voltage, sensors…).", Path: "/api/metrics/{id}",
		Params: []mcpParam{{Name: "id", Type: "integer", Help: "device id", Path: true, Required: true},
			{Name: "metric", Type: "string", Help: "a name from available_metrics", Required: true},
			{Name: "range", Type: "string", Help: "1h, 6h, 24h, 7d or 30d (default 24h)"}}},
	{Name: "available_metrics", Help: "The metrics a device has history of.", Path: "/api/metrics/{id}/available",
		Params: []mcpParam{{Name: "id", Type: "integer", Help: "device id", Path: true, Required: true}}},
	{Name: "find_in_network", Help: "Where a device is seen in the network: on which router, port or access point, by MAC address, IP address or name. Asks every router you see for its DHCP leases, ARP and bridge tables (only reads; up to 75 seconds); needs an operator key. skipped and partly name the routers that were not (fully) read: say so when nothing is found.", Path: "/api/find",
		Params: []mcpParam{{Name: "q", Type: "string", Help: "a MAC address, an IP address or a name, 3 to 64 characters", Required: true},
			{Name: "site", Type: "integer", Help: "only the routers of this site id"}}},
	{Name: "connected_to", Help: "What is connected to a switch or a router, or to one port of it, as last read: the cables to other devices, and the computers, phones and printers with name, address and MAC. readAt null: the tables of that device are not read, so nothing is known of the things on it. Times are epoch ms. Needs an operator key.", Path: "/api/topology/connected",
		Params: []mcpParam{{Name: "device", Type: "integer", Help: "device id (from list_devices)", Required: true}, {Name: "port", Type: "string", Help: "only this port, e.g. ether5"}}},
	{Name: "path_to", Help: "The way from a device, or from a computer or phone by its MAC address, to the main router of its site: each device on it with the ports, the speed and the traffic of the cable to the next one. whole false: Mayak sees no cable further. broken: the device on the way to look at first. drawnByHand: a line an admin drew, not one Mayak sees. A MAC address needs an operator key.", Path: "/api/topology/path",
		Params: []mcpParam{{Name: "device", Type: "integer", Help: "device id (from list_devices)"}, {Name: "mac", Type: "string", Help: "a MAC address, instead of device"}}},
	{Name: "lost_on_map", Help: "What is broken on the network map now: devices that do not answer (behind: it only stands behind that one, look there first) and cables that worked and do not any more, with the ports and since when.", Path: "/api/topology/lost",
		Params: []mcpParam{{Name: "site", Type: "string", Help: "a site id, or none; absent: all you see"}}},
	{Name: "month_report", Help: "A month of the fleet: availability by site, the longest outages, changed configurations, RouterOS versions installed.", Path: "/api/report",
		Params: []mcpParam{{Name: "month", Type: "string", Help: "YYYY-MM (default: the current month)"}}},
	{Name: "list_tunnels", Help: "The WireGuard and IPsec tunnels of the fleet as last read: up or down, since when, when each last went down, which are watched.", Path: "/api/tunnels"},
	{Name: "what_to_improve", Help: "Settings better another way on nearly every network, by the newest complete backup of each router: the id of the advice and the RouterOS command an admin may run by hand; <YOUR-NETWORKS> in it is to be replaced. acked: wanted as it is. checkedAt null: no backup, nothing is known. Needs an admin key.", Path: "/api/hardening",
		Params: []mcpParam{{Name: "device", Type: "integer", Help: "only this device"}}},
	{Name: "important_changes", Help: "Changes of the routers' configurations that matter for their protection and that no admin has marked as seen: a service or VPN switched on, a firewall rule that drops removed, a new account. Times are epoch ms. Needs an admin key.", Path: "/api/config-changes"},
	{Name: "login_attacks", Help: "Addresses that failed to log in to the routers too often (offenders), and the VPN logins the routers refused (vpn), as far as the routers send their logs here; ready says which do.", Path: "/api/ids"},
	{Name: "reference_differences", Help: "The reference configuration: each rule and the devices whose newest complete backup differs from it; noBackup: devices that could not be compared. Needs an admin key.", Path: "/api/config-rules"},
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func rpcResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func rpcError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
}

func (s *Server) mcp(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	if s.Settings == nil || s.Settings.Str("integrations.mcp") != "on" {
		writeError(w, http.StatusNotFound, "the MCP endpoint is off (Settings → Integrations)")
		return
	}
	// a page on another site must not drive it through the browser (DNS rebinding)
	if o := r.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		if err != nil || !s.hostAllowed(u.Host) {
			writeError(w, http.StatusForbidden, "origin not allowed")
			return
		}
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "POST a JSON-RPC message; this server opens no stream")
		return
	}
	if len(r.URL.Query()) > 0 {
		writeError(w, http.StatusBadRequest, "no query parameters")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "message too large")
		return
	}
	var m rpcMessage
	if err := json.Unmarshal(body, &m); err != nil || m.JSONRPC != "2.0" || m.Method == "" {
		rpcError(w, nil, -32600, "not a JSON-RPC 2.0 request (one message per POST)")
		return
	}
	if m.ID == nil { // a notification (initialized, cancelled…): nothing to answer
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch m.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(m.Params, &p)
		version := mcpVersions[0]
		for _, v := range mcpVersions {
			if v == p.ProtocolVersion {
				version = v
			}
		}
		rpcResult(w, m.ID, map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": config.AppName, "version": config.Version},
			"instructions":    "Mayak manages a fleet of MikroTik routers. These tools only read and never change a router. They answer from what Mayak already knows (its last polls, its history, the routers' logs, its backups); only find_in_network asks the routers themselves, so use it when somebody wants to know where a device is, not to browse.",
		})
	case "ping":
		rpcResult(w, m.ID, map[string]any{})
	case "tools/list":
		tools := []any{}
		for _, t := range mcpTools {
			props, required := map[string]any{}, []string{}
			for _, p := range t.Params {
				props[p.Name] = map[string]any{"type": p.Type, "description": p.Help}
				if p.Required {
					required = append(required, p.Name)
				}
			}
			tools = append(tools, map[string]any{"name": t.Name, "description": t.Help,
				"inputSchema": map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false},
				"annotations": map[string]any{"readOnlyHint": true, "openWorldHint": false}})
		}
		rpcResult(w, m.ID, map[string]any{"tools": tools})
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil {
			rpcError(w, m.ID, -32602, "invalid params")
			return
		}
		var tool *mcpTool
		for i := range mcpTools {
			if mcpTools[i].Name == p.Name {
				tool = &mcpTools[i]
			}
		}
		if tool == nil {
			rpcError(w, m.ID, -32602, "unknown tool "+p.Name)
			return
		}
		path, err := tool.request(p.Arguments)
		if err != nil {
			rpcResult(w, m.ID, map[string]any{"isError": true, "content": []any{map[string]any{"type": "text", "text": err.Error()}}})
			return
		}
		status, text := s.mcpGet(r, path)
		rpcResult(w, m.ID, map[string]any{"isError": status != http.StatusOK, "content": []any{map[string]any{"type": "text", "text": text}}})
	default:
		rpcError(w, m.ID, -32601, "method not found: "+m.Method)
	}
}

// request: the GET path and query of a tool call; unknown or missing
// arguments are refused, as the API refuses unknown parameters.
func (t mcpTool) request(args map[string]any) (string, error) {
	known := map[string]mcpParam{}
	for _, p := range t.Params {
		known[p.Name] = p
	}
	names := make([]string, 0, len(args))
	for k := range args {
		names = append(names, k)
	}
	sort.Strings(names)
	path, q := t.Path, url.Values{}
	for _, k := range names {
		p, ok := known[k]
		if !ok {
			return "", fmt.Errorf("unknown argument %q", k)
		}
		var v string
		switch x := args[k].(type) {
		case string:
			v = x
		case float64:
			if p.Type == "integer" && x == float64(int64(x)) {
				v = fmt.Sprint(int64(x))
			} else {
				v = fmt.Sprint(x)
			}
		default:
			return "", fmt.Errorf("argument %q must be a %s", k, p.Type)
		}
		if p.Path {
			path = strings.Replace(path, "{"+k+"}", url.PathEscape(v), 1)
		} else {
			q.Set(k, v)
		}
	}
	for _, p := range t.Params {
		if p.Required {
			if _, ok := args[p.Name]; !ok {
				return "", fmt.Errorf("argument %q is required", p.Name)
			}
		}
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return path, nil
}

// mcpGet runs one GET of the API in process, with the caller's credentials.
func (s *Server) mcpGet(r *http.Request, path string) (int, string) {
	if s.apiMux == nil {
		return http.StatusInternalServerError, "not ready"
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, path, nil)
	if err != nil {
		return http.StatusBadRequest, err.Error()
	}
	for _, h := range []string{"Authorization", "X-API-Key"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	req.RemoteAddr, req.Host = r.RemoteAddr, r.Host
	rec := httptest.NewRecorder()
	s.apiMux.ServeHTTP(rec, req)
	text := rec.Body.String()
	if rec.Code != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &e) == nil && e.Error != "" {
			text = e.Error
		}
		if text == "" {
			text = errors.New(http.StatusText(rec.Code)).Error()
		}
	}
	return rec.Code, text
}
