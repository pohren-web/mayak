package api

// The API description (SPEC M11): an OpenAPI 3.1 document built from the
// routes as they are registered, so it cannot leave one out. Every request
// and answer body is JSON (the strict-input rules: unknown fields and query
// parameters are a 400); errors are {"error": string}.

import (
	"net/http"
	"regexp"
	"strings"

	"mayak/internal/auth"
	"mayak/internal/config"
)

// route: one registered pattern; auth = needs an access token or API key.
type route struct {
	pattern string
	auth    bool
}

// routeSummary: what the main routes do; the rest are told by their path.
var routeSummary = map[string]string{
	"POST /api/auth/passkeys/confirm":               "The prompt for a passkey of the caller: its answer, with the ceremony, confirms a full copy or a restore",
	"POST /api/system/full-copy":                    "The whole of Mayak in one file sealed with copyPassword: its database and the key of the stored passwords (superadmin, no API key; password of the caller again, and the code or a passkey)",
	"PUT /api/system/full-copy/nightly":             "Make a full copy with every nightly one, sealed with copyPassword",
	"DELETE /api/system/full-copy/nightly":          "No nightly full copies any more; those made stay",
	"GET /api/system/restore":                       "How the restore went that this start of the server began with",
	"DELETE /api/system/restore":                    "Forget a copy sent or made ready",
	"POST /api/system/restore/upload":               "Send a copy to be put back: the body is the file as it is",
	"POST /api/system/restore/check":                "Look over the copy sent, or one of the folder (file), and make it ready; changes nothing yet. The token starts it",
	"POST /api/system/restore/start":                "Start the server again with the copy made ready in place of its database",
	"POST /api/devices/writes":                      "Mark the routers Mayak may write to, or take the mark off (signed-in admins, no API key): deviceIds, allowed; confirm: true to mark. None is marked by default",
	"GET /api/health":                               "Whether the server runs and how (provider); the version and the platform only to a signed-in caller or from this computer",
	"GET /api/ssh-keys":                             "SSH keys Mayak signs in to routers with (admins of every site): the public parts only, and how many devices use each",
	"POST /api/ssh-keys":                            "Make a key pair (name; signed-in admins of every site): answers the public part, to be installed on the routers by hand. A device uses it with sshKeyId",
	"DELETE /api/ssh-keys/{id}":                     "Delete a key no device uses",
	"GET /api/discovery/schedule":                   "The scan once a day (admins of every site): plan = null when there is none, else its addresses, ports, hour and how the last run went",
	"PUT /api/discovery/schedule":                   "Scan these addresses every day at this hour (admins of every site); a MikroTik that is no device here is told by the webhook event scan.found, each address once",
	"DELETE /api/discovery/schedule":                "End the scan once a day (admins of every site)",
	"POST /api/auth/login":                          "Sign in with a user name and password; answers an access token and sets the refresh cookie",
	"POST /api/auth/refresh":                        "A new access token from the refresh cookie",
	"GET /api/auth/me":                              "The signed-in user or API key",
	"GET /api/devices":                              "Devices you may see (query: site, status, tag, q, role)",
	"POST /api/devices":                             "Add a device (passwords and the SNMP community are stored encrypted, never returned)",
	"GET /api/devices/{id}":                         "One device with its interfaces, sensors, Wi-Fi, LTE, routing",
	"PUT /api/devices/{id}":                         "Change a device",
	"DELETE /api/devices/{id}":                      "Remove a device",
	"POST /api/devices/{id}/test":                   "Test the connection now (read only)",
	"GET /api/metrics/{id}":                         "Metric history of a device (query: metric, range = 1h, 6h, 24h, 7d or 30d)",
	"GET /api/metrics/{id}/available":               "The metrics a device has history of",
	"GET /api/devices/{id}/state":                   "A router's own state as last read: flash memory, clock and NTP, DHCP pools, tunnels, and (admins) the accounts on it",
	"GET /api/devices/{id}/state/history":           "How the flash memory and the DHCP pools of a router fill up (range 30d or 1y), and about when they are full",
	"GET /api/devices/{id}/login-log":               "Reads the logins in the router's own log, as the login watch does before a block: how many there are (operator and up; only reads)",
	"GET /api/find":                                 "Where a MAC address, an address or a name is seen in the network (query: q, site): asks every router you see for its leases, ARP and bridge hosts, only reads (operators and up)",
	"GET /api/topology":                             "The network map of a site (query: site = an id or none, absent: all; dir = right, down or plan: which of the saved layouts; ports = 1: with the ports of each device): the devices, the cables between them with speed, traffic and STP standby, unmanaged switches, the providers on the uplinks",
	"PUT /api/topology/notes":                       "Keep for everyone the captions and frames of a view (admins; query: site, dir as for the map): notes = a list of kind (text or frame), text, x, y, for a frame w and h; an empty list removes them all; base = the list the edit began from, 409 when it is another by now",
	"PUT /api/topology/shown":                       "Keep for everyone what of a view is drawn (admins; query: site): root = the node the tree starts from, hidden and folded = lists of nodes; all empty: everything, as Mayak draws it",
	"GET /api/topology/layers":                      "What the layers of the network map show (query: site, as for the map): by device its ports with their VLANs, radios with their frequency, clients and how many have a weak signal, temperature, RouterOS and whether a newer release or firmware is there; and the VLANs seen",
	"GET /api/topology/sites":                       "The sites and the tunnels between them, with what happened to each tunnel in the last 30 days (query: dir = right or down, whose places are given)",
	"PUT /api/topology/sites":                       "Keep for everyone where the sites stand on their map (admins of all sites; query: dir): layout = places by site:<id>, root = the site the tree starts from; both empty: as Mayak places them",
	"GET /api/topology/history":                     "What happened to a view (query: site; hours = 24, 168 or 720; loads = 1: with the traffic of its cables and uplinks): when devices and uplinks did not work, when each cable worked and at which speed, when Mayak was not looking",
	"DELETE /api/topology/cables/{id}":              "Stop missing a cable that was taken away on purpose (admins)",
	"POST /api/topology/lines":                      "Draw a line between two devices where Mayak sees no cable (admins): a and b = device ids, aPort, bPort and note may be empty",
	"DELETE /api/topology/lines/{id}":               "Delete a line drawn by hand (admins)",
	"PUT /api/topology/name":                        "Give a device (d:<id>) or an unmanaged switch (s:<device>:<port>) a name of its own on the map (admins); empty: forget it",
	"GET /api/topology/connected":                   "What is connected to a device (query: device; port: only that one): on each port the computers, phones and printers as last read, and the devices its cables lead to (operators and up)",
	"GET /api/topology/path":                        "The way from a device (query: device) or from a thing (query: mac; operators and up) to the main router of its site: device by device, with the ports, their speed and traffic",
	"GET /api/topology/lost":                        "What is broken on the map (query: site): devices that do not answer, which of them only stand behind another one, cables that worked and do not now, since when",
	"GET /api/topology/groups":                      "The departments of a view (query: site) with how many computers, phones, printers are in each, which switches they hang on; the last one is what is in none",
	"POST /api/topology/groups":                     "Make a department of a site (admins; query: site): a name, and words that names of its computers and comments of its ports begin with",
	"PUT /api/topology/groups/{id}":                 "Change the name and the words of a department (admins)",
	"DELETE /api/topology/groups/{id}":              "Delete a department (admins); its things stay on the map",
	"PUT /api/topology/group-of":                    "Say of which department a thing is (mac), or all that is on a port (port) or on a device (admins); group = 0: let Mayak tell",
	"GET /api/topology/plan":                        "The picture under the map of a view (query: site): PNG or JPEG",
	"PUT /api/topology/plan":                        "Keep a picture as the plan of a view (admins; query: site): the body is a PNG or JPEG file, 6 MB at most",
	"DELETE /api/topology/plan":                     "Delete the plan of a view and the places on it (admins)",
	"GET /api/topology/things":                      "What is connected to each port or access point: computers, phones, printers with name, addresses, type and when last seen; hints about ports (operators and up; query: site)",
	"PUT /api/topology/things":                      "Give a connected thing a name and a type by hand (admins); both empty: forget them",
	"PUT /api/topology/ports":                       "Say what a port with several things on it leads to (admins): switch, ap, vms, phone, one; empty: guess again",
	"POST /api/topology/read":                       "Read the switch tables of a view now (operators and up; only reads)",
	"GET /api/report":                               "A month on one page (query: month = YYYY-MM): availability by site, the longest outages, changed configurations, RouterOS versions installed",
	"GET /api/tunnels":                              "The WireGuard and IPsec tunnels of the whole fleet as last read: up or down, since when, when each last went down, which are watched",
	"POST /api/tunnels/watch":                       "Start or stop watching tunnels of several devices at once (admins; nothing on the router changes)",
	"GET /api/devices/{id}/uplinks":                 "The provider links of a device: state, addresses, traffic and quality (loss, delay, jitter) over 24 hours and 7 days",
	"GET /api/devices/{id}/uplinks/quality":         "How well one of them carried, point by point (query: iface, range = 24h, 7d, 30d or 1y); lossPct is of the checks somebody answered, silent counts the others",
	"PUT /api/devices/{id}/ports":                   "Choose the interfaces whose going down and coming up is told (admins; nothing on the router changes)",
	"PUT /api/devices/{id}/tunnels":                 "Choose the tunnels whose going down and coming up is told (admins; nothing on the router changes)",
	"GET /api/sites":                                "Sites you may see",
	"GET /api/alerts":                               "Active alerts",
	"GET /api/logs":                                 "Router log messages received over syslog",
	"GET /api/logs/sources":                         "When each router last sent a line of its log, and which stopped",
	"GET /api/backups":                              "Configuration backups",
	"GET /api/backups/restore-ready":                "What each router's newest complete backup does not hold, and whether an admin has written it down (admins)",
	"PUT /api/backups/{id}/noted":                   "What this backup does not hold is written down, or no longer (signed-in admins; the passwords are not sent)",
	"GET /api/backups/{id}/restore":                 "What a copy does not hold, and the file to put the router back with (?download=1; admins; nothing goes to a router)",
	"GET /api/devices/{id}/vpn-users":               "Who may dial in to the router over PPP and when each was last there, as the polls read it (admins; never a password)",
	"PUT /api/devices/{id}/vpn-users":               "Mark one of them as moved to a new VPN, or take the mark back: {\"name\", \"moved\"} (admins; a note of Mayak, nothing goes to the router)",
	"GET /api/upgrades/by-hand":                     "The routers behind the latest of their channel in the order to upgrade them by hand, with what to look at first (operator and up; nothing goes to a router)",
	"GET /api/hardening":                            "What to improve on each router, with the command for it, by its newest complete backup (admins; asks no router and changes none)",
	"GET /api/config-changes":                       "Changes of the routers' configurations that matter for their protection, not seen yet by an admin; all=1: the seen ones of the last 90 days too (admins; asks no router)",
	"PUT /api/config-changes/{id}/seen":             "An admin has seen this change: it leaves the dashboard (signed-in admins only)",
	"GET /api/config-rules":                         "The reference configuration: its rules and the devices whose newest complete backup differs (admins; asks no router)",
	"POST /api/config-rules":                        "Add a rule: a command that must, or must not, be there (admins of every site)",
	"POST /api/config-rules/try":                    "What a rule would find, without saving it",
	"PUT /api/config-rules/{id}":                    "Change a rule",
	"DELETE /api/config-rules/{id}":                 "Delete a rule",
	"POST /api/backups/search":                      "Which routers have a text in their newest complete backup (admins; changes nothing, asks no router)",
	"GET /api/activity":                             "The activity log",
	"GET /api/settings":                             "Live settings (Settings page); the environment wins",
	"PUT /api/settings":                             "Change live settings (superadmin)",
	"GET /api/openapi.json":                         "This description",
	"POST /mcp":                                     "MCP endpoint for assistants (JSON-RPC over Streamable HTTP, read-only tools; off unless Settings → Integrations → MCP is on)",
	"GET /metrics":                                  "Prometheus metrics from the database (off unless Settings → Integrations → Prometheus is on)",
	"POST /api/commands/runs":                       "Start a bulk command (confirmation, safety stop; ADR-0005)",
	"POST /api/commands/check":                      "What in a command may cut a router off or lose data; nothing is sent",
	"POST /api/devices/{id}/dhcp-leases":            "A static DHCP lease (operator and up; confirm): address, mac, server, comment; pin = true makes the client's own lease static. The router looks first whether the address is free (409: who has it)",
	"GET /api/devices/{id}/wireguard/offer":         "What a new WireGuard client can get (operator and up; only reads the router): its WireGuard interfaces with the next free IPv4 and IPv6 address, where it is reached, its private networks",
	"POST /api/devices/{id}/dhcp-leases/edit":       "Change the static lease of mac at address (operator and up; confirm): action = disable, enable, change (comment, and to = a new address) or delete. The lease of the computer Mayak comes from is refused (409)",
	"GET /api/devices/{id}/vlans":                   "The bridges of a router with their ports and VLANs, how Mayak itself passes them, and why no plan is made for one (operator and up; read from the router, kept 10 minutes, fresh=1 reads again)",
	"POST /api/devices/{id}/vlans/plan":             "What a change of a bridge's VLANs would come to: the commands, what takes them back, why it is refused, the VLANs afterwards. Sends nothing to the router, and nothing here can",
	"POST /api/devices/{id}/wireguard/clients/edit": "Change the WireGuard peer publicKey of interface (operator and up; confirm): action = disable, enable, change (name, address4, address6) or delete. A peer Mayak itself comes through is refused (409); what might cut it off all the same runs under an undo timer",
	"POST /api/devices/{id}/wireguard/command":      "The same client as a command to paste into the router (operator and up): Mayak only reads the router and sends it nothing, so it works on an installation that only reads. The answer holds the command, the configuration and its QR code, once",
	"POST /api/devices/{id}/wireguard/clients":      "Add a WireGuard client (operator and up; confirm). Mayak makes the key pair, the router gets the public key; the answer holds the configuration and its QR code, once: the private key is kept nowhere",
	"POST /api/devices/{id}/reboot":                 "Reboot a router (operator and up; confirmation)",
	"GET /api/devices/{id}/config/{area}":           "Read one configuration area of a router",
}

var pathParam = regexp.MustCompile(`\{([a-zA-Z0-9_]+)(\.\.\.)?\}`)

func (s *Server) openAPIDoc() map[string]any {
	errResp := func(what string) map[string]any {
		return map[string]any{"description": what, "content": map[string]any{"application/json": map[string]any{
			"schema": map[string]any{"$ref": "#/components/schemas/Error"}}}}
	}
	paths := map[string]map[string]any{}
	for _, rt := range s.routes {
		method, path, ok := strings.Cut(rt.pattern, " ")
		if !ok {
			continue
		}
		var params []any
		for _, m := range pathParam.FindAllStringSubmatch(path, -1) {
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
		}
		path = pathParam.ReplaceAllString(path, "{$1}")
		tag := "server"
		if parts := strings.Split(strings.TrimPrefix(path, "/api/"), "/"); strings.HasPrefix(path, "/api/") && parts[0] != "" {
			tag = parts[0]
		} else if path == "/metrics" {
			tag = "metrics"
		}
		summary := routeSummary[rt.pattern]
		if summary == "" {
			summary = method + " " + path
		}
		ok200 := map[string]any{"description": "OK", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{}}}}
		if path == "/metrics" {
			ok200 = map[string]any{"description": "OK", "content": map[string]any{"text/plain": map[string]any{"schema": map[string]any{"type": "string"}}}}
		}
		op := map[string]any{
			"summary": summary, "tags": []string{tag},
			"responses": map[string]any{
				"200": ok200, "400": errResp("Invalid input: unknown fields and query parameters are refused"),
				"404": errResp("Not found, or not visible to you"), "422": errResp("Understood but not possible"),
				"502": errResp("The router did not answer as expected"),
			},
		}
		if params != nil {
			op["parameters"] = params
		}
		if method == "POST" || method == "PUT" || method == "PATCH" {
			op["requestBody"] = map[string]any{"required": false, "content": map[string]any{"application/json": map[string]any{
				"schema": map[string]any{"type": "object"}}}}
		}
		resp := op["responses"].(map[string]any)
		if rt.auth {
			resp["401"] = errResp("Not signed in, or the token or key is not valid")
			resp["403"] = errResp("Your role or site scope does not allow it")
		} else {
			op["security"] = []any{}
		}
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		paths[path][strings.ToLower(method)] = op
	}
	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{"title": config.AppName + " API", "version": config.Version,
			"description": "The API the web interface uses. Sign in with POST /api/auth/login (access token) or use an API key (Settings → API Keys) as a bearer token or X-API-Key. Inputs are strict: unknown JSON fields and query parameters are a 400. Passwords, SNMP communities and other secrets are never returned."},
		"servers":  []any{map[string]any{"url": "/"}},
		"security": []any{map[string]any{"bearer": []string{}}, map[string]any{"apiKey": []string{}}},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearer": map[string]any{"type": "http", "scheme": "bearer", "description": "An access token or an API key"},
				"apiKey": map[string]any{"type": "apiKey", "in": "header", "name": "X-API-Key"},
			},
			"schemas": map[string]any{"Error": map[string]any{"type": "object", "required": []string{"error"},
				"properties": map[string]any{"error": map[string]any{"type": "string"}}}},
		},
		"paths": paths,
	}
}

func (s *Server) openAPI(w http.ResponseWriter, r *http.Request, _ *auth.User) {
	if len(r.URL.Query()) > 0 {
		writeError(w, http.StatusBadRequest, "no query parameters")
		return
	}
	writeJSON(w, http.StatusOK, s.openAPIDoc())
}
