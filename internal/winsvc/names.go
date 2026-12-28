package winsvc

const (
	// Name of the Windows service.
	Name = "Mayak"
	// Account is the virtual service account the service runs as.
	Account = `NT SERVICE\` + Name
)
