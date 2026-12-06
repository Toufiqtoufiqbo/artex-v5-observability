package db

import (
	"net"
	"strings"
)

// AddAutoScope records the conservative task scope implied by ONE explicitly
// inserted asset item (source='auto').
//
// The entry must be CONTAINED in scope the task already has. Auto-inserting is a
// way to note what was found INSIDE an engagement, not to authorize a new one: an
// inserted asset's values are the model's assertion, and a root_domain row
// authorizes every host under that domain — so honouring an unconstrained one
// lets a worker self-grant authorization ("insert victim-corp.com, then the next
// round's scope check passes for all of it"). An entry that would widen the scope
// is skipped: the asset is still recorded, it is simply not authorized by this
// path (add_task_scope remains the explicit way to widen).
//
// The store error path fails closed too (no scope we cannot verify).
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	if taskID <= 0 {
		return nil
	}
	// Compute the would-be entry at the asset's own granularity, then check it
	// against the scope the task already has.
	var want TaskScope
	switch assetType {
	case "root_domain", "subdomain":
		if d := DomainKey(domain); d != "" {
			want = TaskScope{TaskID: taskID, Kind: assetType, Domain: d}
		}
	case "service", "endpoint":
		host := domain
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		host = DomainKey(host)
		switch {
		case host != "" && net.ParseIP(host) == nil:
			want = TaskScope{TaskID: taskID, Kind: "subdomain", Domain: host}
		default:
			// IP-literal host or no host: fall back to an ip scope if we have one.
			if c := ipToHostCIDR(ip); c != "" {
				want = TaskScope{TaskID: taskID, Kind: "ip", Net: c}
			}
		}
	case "ip":
		if c := ipToHostCIDR(ip); c != "" {
			want = TaskScope{TaskID: taskID, Kind: "ip", Net: c}
		}
	}
	if want.Kind == "" {
		return nil
	}
	existing, err := s.ListTaskScope(taskID)
	if err != nil {
		return err // fail closed: do not grant scope we cannot verify
	}
	if !autoScopeContained(existing, want) {
		return nil
	}
	return s.upsertTaskScope(want)
}

// autoScopeContained reports whether want is already inside some existing entry,
// i.e. it narrows rather than widens the task's authorization.
func autoScopeContained(existing []TaskScope, want TaskScope) bool {
	host := strings.ToLower(strings.TrimSpace(want.Domain))
	wantIP := net.ParseIP(strings.TrimSpace(strings.Split(want.Net, "/")[0]))
	for _, e := range existing {
		switch kind := strings.ToLower(strings.TrimSpace(e.Kind)); kind {
		case "root_domain":
			if d := strings.ToLower(strings.TrimSpace(e.Domain)); d != "" && host != "" &&
				(host == d || strings.HasSuffix(host, "."+d)) {
				return true
			}
		case "subdomain":
			if d := strings.ToLower(strings.TrimSpace(e.Domain)); d != "" && host != "" && host == d {
				return true
			}
		case "ip", "cidr":
			if wantIP == nil {
				continue
			}
			if _, n, err := net.ParseCIDR(strings.TrimSpace(e.Net)); err == nil && n != nil {
				if n.Contains(wantIP) {
					return true
				}
				continue
			}
			if eip := net.ParseIP(strings.TrimSpace(strings.Split(e.Net, "/")[0])); eip != nil && eip.Equal(wantIP) {
				return true
			}
		}
	}
	return false
}