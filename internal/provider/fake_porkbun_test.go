package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// fakePorkbun is an in-memory stand-in for the subset of the Porkbun API the
// provider uses. It models the documented behaviours the provider depends on:
// edits keep omitted fields, duplicate creates fail with DUPLICATE_RECORD,
// unknown record IDs fail with INVALID_RECORD_ID, an empty nameserver list is
// rejected, and nameservers come back in a different order than they were set.
type fakePorkbun struct {
	t   *testing.T
	srv *httptest.Server

	mu       sync.Mutex
	nextID   int64
	records  map[string][]*fakeRecord
	dnssec   map[string]map[string]fakeDNSSEC
	ns       map[string][]string
	forwards map[string][]fakeForward
	domains  []fakeDomain
}

type fakeRecord struct {
	ID      int64
	Name    string // fully qualified
	Type    string
	Content string
	TTL     int64
	Prio    int64
	Notes   string
}

type fakeDNSSEC struct {
	KeyTag     string `json:"keyTag"`
	Alg        string `json:"alg"`
	DigestType string `json:"digestType"`
	Digest     string `json:"digest"`
}

type fakeForward struct {
	ID          string `json:"id"`
	Subdomain   string `json:"subdomain"`
	Location    string `json:"location"`
	Type        string `json:"type"`
	IncludePath string `json:"includePath"`
	Wildcard    string `json:"wildcard"`
}

type fakeDomain struct {
	Name   string
	Labels []map[string]string
}

func newFakePorkbun(t *testing.T) *fakePorkbun {
	t.Helper()
	f := &fakePorkbun{
		t:        t,
		nextID:   1000,
		records:  map[string][]*fakeRecord{},
		dnssec:   map[string]map[string]fakeDNSSEC{},
		ns:       map[string][]string{},
		forwards: map[string][]fakeForward{},
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

// factories returns provider factories that point the provider at this fake.
func (f *fakePorkbun) factories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){
		"porkbun": providerserver.NewProtocol6WithError(&PorkbunProvider{
			version: "test",
			baseURL: f.srv.URL + "/api/json/v3",
		}),
	}
}

// providerConfig is the provider block for unit tests. Retries are disabled
// so that error paths fail fast.
const providerConfig = `
provider "porkbun" {
  api_key        = "pk1_test"
  secret_api_key = "sk1_test"
  max_retries    = 0
}
`

func (f *fakePorkbun) addRecord(domain string, r fakeRecord) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	r.ID = f.nextID
	f.records[domain] = append(f.records[domain], &r)
	return r.ID
}

func (f *fakePorkbun) deleteAllRecords(domain string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.records, domain)
}

func (f *fakePorkbun) recordCount(domain string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.records[domain])
}

func (f *fakePorkbun) nameservers(domain string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ns[domain])
}

func (f *fakePorkbun) addForward(domain string, fw fakeForward) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	fw.ID = strconv.FormatInt(f.nextID, 10)
	f.forwards[domain] = append(f.forwards[domain], fw)
	return fw.ID
}

func (f *fakePorkbun) forwardCount(domain string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.forwards[domain])
}

func (f *fakePorkbun) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	_, rest, ok := strings.Cut(r.URL.Path, "/api/json/v3/")
	if !ok {
		f.fail(w, http.StatusNotFound, "NOT_FOUND", "unknown path")
		return
	}
	seg := strings.Split(rest, "/")

	body := map[string]any{}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}

	switch {
	case len(seg) >= 3 && seg[0] == "dns" && seg[1] == "create":
		f.dnsCreate(w, seg[2], body)
	case len(seg) >= 3 && seg[0] == "dns" && seg[1] == "retrieve":
		f.dnsRetrieve(w, seg[2], seg[3:])
	case len(seg) == 4 && seg[0] == "dns" && seg[1] == "edit":
		f.dnsEdit(w, seg[2], seg[3], body)
	case len(seg) == 4 && seg[0] == "dns" && seg[1] == "delete":
		f.dnsDelete(w, seg[2], seg[3])
	case len(seg) == 3 && seg[0] == "dns" && seg[1] == "getDnssecRecords":
		f.ok(w, map[string]any{"records": f.dnssec[seg[2]]})
	case len(seg) == 3 && seg[0] == "dns" && seg[1] == "createDnssecRecord":
		f.dnssecCreate(w, seg[2], body)
	case len(seg) == 4 && seg[0] == "dns" && seg[1] == "deleteDnssecRecord":
		delete(f.dnssec[seg[2]], seg[3])
		f.ok(w, nil)
	case len(seg) == 3 && seg[0] == "domain" && seg[1] == "getNs":
		// The registry returns nameservers as an unordered set.
		ns := slices.Clone(f.ns[seg[2]])
		slices.Reverse(ns)
		f.ok(w, map[string]any{"ns": ns})
	case len(seg) == 3 && seg[0] == "domain" && seg[1] == "updateNs":
		f.updateNs(w, seg[2], body)
	case len(seg) == 3 && seg[0] == "domain" && seg[1] == "getUrlForwarding":
		fw := f.forwards[seg[2]]
		if fw == nil {
			fw = []fakeForward{}
		}
		f.ok(w, map[string]any{"forwards": fw})
	case len(seg) == 3 && seg[0] == "domain" && seg[1] == "addUrlForward":
		f.addURLForward(w, seg[2], body)
	case len(seg) == 4 && seg[0] == "domain" && seg[1] == "deleteUrlForward":
		f.forwards[seg[2]] = slices.DeleteFunc(f.forwards[seg[2]], func(fw fakeForward) bool { return fw.ID == seg[3] })
		f.ok(w, nil)
	case len(seg) == 2 && seg[0] == "domain" && seg[1] == "listAll":
		f.listAll(w, body)
	case len(seg) == 3 && seg[0] == "ssl" && seg[1] == "retrieve":
		f.ok(w, map[string]any{
			"certificatechain": "-----BEGIN CERTIFICATE-----\nchain\n-----END CERTIFICATE-----\n",
			"privatekey":       "-----BEGIN PRIVATE KEY-----\nkey\n-----END PRIVATE KEY-----\n",
			"publickey":        "-----BEGIN PUBLIC KEY-----\npub\n-----END PUBLIC KEY-----\n",
		})
	default:
		f.t.Errorf("fake porkbun: unexpected request %s %s", r.Method, r.URL.Path)
		f.fail(w, http.StatusNotFound, "NOT_FOUND", "unknown endpoint")
	}
}

func (f *fakePorkbun) dnsCreate(w http.ResponseWriter, domain string, body map[string]any) {
	name := fqdn(str(body["name"]), domain)
	typ, content := str(body["type"]), str(body["content"])
	for _, rec := range f.records[domain] {
		if strings.EqualFold(rec.Name, name) && rec.Type == typ && rec.Content == content {
			f.fail(w, http.StatusBadRequest, "DUPLICATE_RECORD", "A record with this name, type and content already exists.")
			return
		}
	}
	ttl := num(body["ttl"])
	if ttl == 0 {
		ttl = 600
	}
	f.nextID++
	f.records[domain] = append(f.records[domain], &fakeRecord{
		ID: f.nextID, Name: name, Type: typ, Content: content, TTL: ttl, Prio: num(body["prio"]),
	})
	f.ok(w, map[string]any{"id": f.nextID}) // the create response id is a JSON number
}

func (f *fakePorkbun) dnsRetrieve(w http.ResponseWriter, domain string, rest []string) {
	out := []map[string]any{}
	for _, rec := range f.records[domain] {
		if len(rest) > 0 && strconv.FormatInt(rec.ID, 10) != rest[0] {
			continue
		}
		var prio any // null for record types without a priority
		if rec.Type == "MX" || rec.Type == "SRV" {
			prio = strconv.FormatInt(rec.Prio, 10)
		}
		out = append(out, map[string]any{
			"id": strconv.FormatInt(rec.ID, 10), "name": rec.Name, "type": rec.Type, "content": rec.Content,
			"ttl": strconv.FormatInt(rec.TTL, 10), "prio": prio, "notes": rec.Notes,
		})
	}
	if len(rest) > 0 && len(out) == 0 {
		f.fail(w, http.StatusBadRequest, "INVALID_RECORD_ID", "Invalid record ID.")
		return
	}
	f.ok(w, map[string]any{"records": out})
}

func (f *fakePorkbun) dnsEdit(w http.ResponseWriter, domain, id string, body map[string]any) {
	rec := f.findRecord(domain, id)
	if rec == nil {
		f.fail(w, http.StatusBadRequest, "INVALID_RECORD_ID", "Invalid record ID.")
		return
	}
	// Fields left out keep their current value; "name": "" moves to the apex.
	if v, ok := body["name"]; ok {
		rec.Name = fqdn(str(v), domain)
	}
	if v, ok := body["type"]; ok {
		rec.Type = str(v)
	}
	if v, ok := body["content"]; ok {
		rec.Content = str(v)
	}
	if v, ok := body["ttl"]; ok {
		rec.TTL = num(v)
	}
	if v, ok := body["prio"]; ok {
		rec.Prio = num(v)
	}
	f.ok(w, nil)
}

func (f *fakePorkbun) dnsDelete(w http.ResponseWriter, domain, id string) {
	if f.findRecord(domain, id) == nil {
		f.fail(w, http.StatusBadRequest, "INVALID_RECORD_ID", "Invalid record ID.")
		return
	}
	f.records[domain] = slices.DeleteFunc(f.records[domain], func(rec *fakeRecord) bool {
		return strconv.FormatInt(rec.ID, 10) == id
	})
	f.ok(w, nil)
}

func (f *fakePorkbun) findRecord(domain, id string) *fakeRecord {
	for _, rec := range f.records[domain] {
		if strconv.FormatInt(rec.ID, 10) == id {
			return rec
		}
	}
	return nil
}

func (f *fakePorkbun) dnssecCreate(w http.ResponseWriter, domain string, body map[string]any) {
	rec := fakeDNSSEC{KeyTag: str(body["keyTag"]), Alg: str(body["alg"]), DigestType: str(body["digestType"]), Digest: str(body["digest"])}
	if rec.KeyTag == "" || rec.Alg == "" || rec.DigestType == "" || rec.Digest == "" {
		f.fail(w, http.StatusBadRequest, "INVALID_DNSSEC", "keyTag, alg, digestType and digest are required.")
		return
	}
	if f.dnssec[domain] == nil {
		f.dnssec[domain] = map[string]fakeDNSSEC{}
	}
	f.dnssec[domain][rec.KeyTag] = rec
	f.ok(w, nil)
}

func (f *fakePorkbun) updateNs(w http.ResponseWriter, domain string, body map[string]any) {
	raw, _ := body["ns"].([]any)
	if len(raw) == 0 {
		f.fail(w, http.StatusBadRequest, "INVALID_NS", "invalid name server list")
		return
	}
	ns := make([]string, 0, len(raw))
	for _, v := range raw {
		ns = append(ns, str(v))
	}
	f.ns[domain] = ns
	f.ok(w, nil)
}

func (f *fakePorkbun) addURLForward(w http.ResponseWriter, domain string, body map[string]any) {
	f.nextID++
	f.forwards[domain] = append(f.forwards[domain], fakeForward{
		ID: strconv.FormatInt(f.nextID, 10), Subdomain: str(body["subdomain"]), Location: str(body["location"]),
		Type: str(body["type"]), IncludePath: str(body["includePath"]), Wildcard: str(body["wildcard"]),
	})
	f.ok(w, nil)
}

func (f *fakePorkbun) listAll(w http.ResponseWriter, body map[string]any) {
	start := int(num(body["start"]))
	filter := str(body["domain"])
	withLabels := str(body["includeLabels"]) == "yes"

	out := []map[string]any{}
	for _, d := range f.domains {
		if filter != "" && !strings.EqualFold(d.Name, filter) {
			continue
		}
		entry := map[string]any{
			"domain": d.Name, "status": "ACTIVE", "tld": d.Name[strings.LastIndex(d.Name, ".")+1:],
			"createDate": "2020-01-02 03:04:05", "expireDate": "2030-01-02 03:04:05",
			"securityLock": "1", "whoisPrivacy": "1", "autoRenew": 1, "notLocal": 0,
		}
		if withLabels {
			entry["labels"] = d.Labels
		}
		out = append(out, entry)
	}
	if start >= len(out) {
		out = []map[string]any{}
	} else {
		out = out[start:]
	}
	f.ok(w, map[string]any{"domains": out})
}

func (f *fakePorkbun) ok(w http.ResponseWriter, extra map[string]any) {
	resp := map[string]any{"status": "SUCCESS"}
	for k, v := range extra {
		resp[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (f *fakePorkbun) fail(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ERROR", "code": code, "message": message})
}

func fqdn(name, domain string) string {
	if name == "" {
		return domain
	}
	return name + "." + domain
}

func str(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}

func num(v any) int64 {
	switch t := v.(type) {
	case float64:
		return int64(t)
	case string:
		n, _ := strconv.ParseInt(t, 10, 64)
		return n
	default:
		return 0
	}
}
