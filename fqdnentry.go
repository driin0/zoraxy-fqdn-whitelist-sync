package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
)

// FQDNEntry is a hostname a rule or a template authorises the addresses of.
// Note lives only in the plugin config: the marker in Zoraxy names the FQDN
// alone. A later per-FQDN property is a field here, not a new format.
type FQDNEntry struct {
	Name string `json:"name"`
	Note string `json:"note,omitempty"`
	// IPv6Network authorises the whole /64 around each IPv6 address the name
	// resolves to, instead of the address alone: for the router of a site,
	// whose devices each have an address of their own. See network.go.
	IPv6Network bool `json:"ipv6_network,omitempty"`
}

// UnmarshalJSON also reads the bare string that configs before schema 4, and
// the exports made then, hold for each FQDN. Writing always gives an object. A
// null, which v1.2.1 read as an empty name, stays one: it is reported on its
// rule, and does not stop the plugin.
func (e *FQDNEntry) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	switch {
	case len(data) > 0 && data[0] == '"':
		*e = FQDNEntry{}
		return json.Unmarshal(data, &e.Name)
	case len(data) > 0 && data[0] == '{':
		type plain FQDNEntry
		var p plain
		if err := json.Unmarshal(data, &p); err != nil {
			return err
		}
		*e = FQDNEntry(p)
		return nil
	case string(data) == "null":
		*e = FQDNEntry{}
		return nil
	}
	return fmt.Errorf("an fqdn must be a hostname or an object with a name: %w",
		&json.UnmarshalTypeError{Value: "other value", Type: reflect.TypeFor[FQDNEntry]()})
}

// fqdnNames are the names in list, in order: what resolves and owns entries.
func fqdnNames(list []FQDNEntry) []string {
	names := make([]string, 0, len(list))
	for _, e := range list {
		names = append(names, e.Name)
	}
	return names
}

// fqdnIndex is where list first holds name, or -1.
func fqdnIndex(list []FQDNEntry, name string) int {
	for i, e := range list {
		if e.Name == name {
			return i
		}
	}
	return -1
}

func cloneFQDNs(list []FQDNEntry) []FQDNEntry {
	return append([]FQDNEntry{}, list...)
}
