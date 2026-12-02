package provider

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/compare"
	"github.com/hashicorp/terraform-plugin-testing/echoprovider"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/knownvalue"
	"github.com/hashicorp/terraform-plugin-testing/plancheck"
	"github.com/hashicorp/terraform-plugin-testing/statecheck"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
	"github.com/hashicorp/terraform-plugin-testing/tfjsonpath"
	"github.com/hashicorp/terraform-plugin-testing/tfversion"
)

// These tests run the full Terraform lifecycle (plan, apply, refresh, import,
// destroy) against the in-memory fake Porkbun API, so they need no
// credentials. After every apply the harness also checks that a fresh plan is
// empty, which is what catches drift bugs.

func dnsRecordConfig(domain, attrs string) string {
	return providerConfig + fmt.Sprintf(`
resource "porkbun_dns_record" "test" {
  domain = %q
%s
}
`, domain, attrs)
}

func TestUnitDNSRecordResource_lifecycle(t *testing.T) {
	fake := newFakePorkbun(t)
	const domain = "example.com"
	idUnchanged := statecheck.CompareValue(compare.ValuesSame())

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: dnsRecordConfig(domain, `
  subdomain = "www"
  type      = "A"
  content   = "192.0.2.1"
`),
				ConfigStateChecks: []statecheck.StateCheck{
					idUnchanged.AddStateValue("porkbun_dns_record.test", tfjsonpath.New("id")),
					statecheck.ExpectKnownValue("porkbun_dns_record.test", tfjsonpath.New("ttl"), knownvalue.Int64Exact(600)),
					statecheck.ExpectKnownValue("porkbun_dns_record.test", tfjsonpath.New("prio"), knownvalue.Int64Exact(0)),
					statecheck.ExpectKnownValue("porkbun_dns_record.test", tfjsonpath.New("notes"), knownvalue.StringExact("")),
				},
			},
			{
				// Content, TTL and subdomain changes are edits in place.
				Config: dnsRecordConfig(domain, `
  subdomain = "web"
  type      = "A"
  content   = "192.0.2.2"
  ttl       = 3600
`),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("porkbun_dns_record.test", plancheck.ResourceActionUpdate),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					idUnchanged.AddStateValue("porkbun_dns_record.test", tfjsonpath.New("id")),
					statecheck.ExpectKnownValue("porkbun_dns_record.test", tfjsonpath.New("subdomain"), knownvalue.StringExact("web")),
					statecheck.ExpectKnownValue("porkbun_dns_record.test", tfjsonpath.New("content"), knownvalue.StringExact("192.0.2.2")),
				},
			},
			{
				ResourceName:        "porkbun_dns_record.test",
				ImportState:         true,
				ImportStateVerify:   true,
				ImportStateIdPrefix: domain + ":",
			},
		},
		CheckDestroy: func(*terraform.State) error {
			if n := fake.recordCount(domain); n != 0 {
				return fmt.Errorf("expected no records after destroy, found %d", n)
			}
			return nil
		},
	})
}

func TestUnitDNSRecordResource_apexMultiLabelTLD(t *testing.T) {
	fake := newFakePorkbun(t)

	// subdomain omitted: the record goes on the apex, and reading it back
	// under a multi-label suffix must not invent a subdomain.
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: dnsRecordConfig("example.co.uk", `
  type    = "TXT"
  content = "v=spf1 -all"
`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("porkbun_dns_record.test", tfjsonpath.New("subdomain"), knownvalue.StringExact("")),
				},
			},
			{
				Config: dnsRecordConfig("example.co.uk", `
  subdomain = "mail"
  type      = "TXT"
  content   = "v=spf1 -all"
`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("porkbun_dns_record.test", tfjsonpath.New("subdomain"), knownvalue.StringExact("mail")),
				},
			},
		},
	})
}

func TestUnitDNSRecordResource_prio(t *testing.T) {
	fake := newFakePorkbun(t)
	mx := func(prio int) string {
		return dnsRecordConfig("example.com", fmt.Sprintf(`
  type    = "MX"
  content = "mail.example.com"
  prio    = %d
`, prio))
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{Config: mx(10)},
			{
				Config: mx(20),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("porkbun_dns_record.test", plancheck.ResourceActionUpdate),
					},
				},
			},
			{
				// The edit endpoint keeps an omitted prio, and a zero prio is
				// omitted, so resetting to 0 must replace the record.
				Config: mx(0),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("porkbun_dns_record.test", plancheck.ResourceActionDestroyBeforeCreate),
					},
				},
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("porkbun_dns_record.test", tfjsonpath.New("prio"), knownvalue.Int64Exact(0)),
				},
			},
		},
	})
}

func TestUnitDNSRecordResource_deletedOutsideTerraform(t *testing.T) {
	fake := newFakePorkbun(t)
	config := dnsRecordConfig("example.com", `
  subdomain = "www"
  type      = "A"
  content   = "192.0.2.1"
`)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{Config: config},
			{
				PreConfig: func() { fake.deleteAllRecords("example.com") },
				Config:    config,
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("porkbun_dns_record.test", plancheck.ResourceActionCreate),
					},
				},
			},
		},
	})
}

func TestUnitDNSRecordResource_duplicate(t *testing.T) {
	fake := newFakePorkbun(t)
	id := fake.addRecord("example.com", fakeRecord{Name: "www.example.com", Type: "A", Content: "192.0.2.1", TTL: 600})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: dnsRecordConfig("example.com", `
  subdomain = "www"
  type      = "A"
  content   = "192.0.2.1"
`),
				ExpectError: regexp.MustCompile(fmt.Sprintf(`(?s)DNS Record Already Exists.*example\.com:%d`, id)),
			},
		},
	})
}

func TestUnitDNSRecordResource_invalidImportID(t *testing.T) {
	fake := newFakePorkbun(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config:        dnsRecordConfig("example.com", `type = "A"`+"\n"+`content = "192.0.2.1"`),
				ResourceName:  "porkbun_dns_record.test",
				ImportState:   true,
				ImportStateId: "example.com",
				ExpectError:   regexp.MustCompile(`Expected format: <domain>:<record_id>`),
			},
		},
	})
}

func dnssecConfig(attrs string) string {
	return providerConfig + fmt.Sprintf(`
resource "porkbun_dnssec_record" "test" {
  domain = "example.com"
%s
}
`, attrs)
}

const dsData = `
  ds_data = {
    key_tag     = "64087"
    algorithm   = 13
    digest_type = 2
    digest      = "15E445BD08128BDC213E25F1C8227DF4CB35186CAC701C1C335B2C406D5530DC"
  }
`

func TestUnitDNSSECRecordResource_lifecycle(t *testing.T) {
	fake := newFakePorkbun(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: dnssecConfig(`max_sig_life = 86400` + dsData),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("porkbun_dnssec_record.test", tfjsonpath.New("ds_data").AtMapKey("key_tag"), knownvalue.StringExact("64087")),
				},
			},
			{
				ResourceName: "porkbun_dnssec_record.test",
				ImportState:  true,
				ImportStateIdFunc: func(*terraform.State) (string, error) {
					return "example.com:64087", nil
				},
				ImportStateVerify:                    true,
				ImportStateVerifyIdentifierAttribute: "ds_data.key_tag",
				ImportStateVerifyIgnore:              []string{"max_sig_life"}, // not returned by the API
			},
		},
		CheckDestroy: func(*terraform.State) error {
			if len(fake.dnssec["example.com"]) != 0 {
				return errors.New("expected the DNSSEC record to be deleted")
			}
			return nil
		},
	})
}

func TestUnitDNSSECRecordResource_requiresDSData(t *testing.T) {
	fake := newFakePorkbun(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: dnssecConfig(`
  key_data = {
    flags      = 257
    protocol   = 3
    algorithm  = 13
    public_key = "AwEAAQ=="
  }
`),
				ExpectError: regexp.MustCompile(`(?s)ds_data.*required`),
			},
		},
	})
}

func nameserversConfig(ns ...string) string {
	return providerConfig + fmt.Sprintf(`
resource "porkbun_nameservers" "test" {
  domain      = "example.com"
  nameservers = %s
}
`, hclList(ns))
}

func hclList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = fmt.Sprintf("%q", s)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func TestUnitNameserversResource_lifecycle(t *testing.T) {
	fake := newFakePorkbun(t)

	// The fake returns nameservers in reverse order; the empty-plan check
	// after each apply proves a reordering is not reported as drift.
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{Config: nameserversConfig("ns1.example.net", "ns2.example.net")},
			{
				Config: nameserversConfig("ns1.example.net", "ns2.example.net", "ns3.example.net"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("porkbun_nameservers.test", plancheck.ResourceActionUpdate),
					},
				},
			},
			{
				ResourceName:                         "porkbun_nameservers.test",
				ImportState:                          true,
				ImportStateId:                        "example.com",
				ImportStateVerifyIdentifierAttribute: "domain",
				// Import reads the registry's order, not the configured one.
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"nameservers"},
			},
		},
		CheckDestroy: func(*terraform.State) error {
			got := fake.nameservers("example.com")
			if !slices.Equal(got, []string(porkbunDefaultNameservers)) {
				return fmt.Errorf("expected Porkbun's default nameservers after destroy, got %v", got)
			}
			return nil
		},
	})
}

func TestUnitNameserversResource_domainChangeReplaces(t *testing.T) {
	fake := newFakePorkbun(t)
	config := func(domain string) string {
		return providerConfig + fmt.Sprintf(`
resource "porkbun_nameservers" "test" {
  domain      = %q
  nameservers = ["ns1.example.net", "ns2.example.net"]
}
`, domain)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{Config: config("example.com")},
			{
				Config: config("example.org"),
				ConfigPlanChecks: resource.ConfigPlanChecks{
					PreApply: []plancheck.PlanCheck{
						plancheck.ExpectResourceAction("porkbun_nameservers.test", plancheck.ResourceActionDestroyBeforeCreate),
					},
				},
				Check: func(*terraform.State) error {
					// The old domain got its defaults back.
					if got := fake.nameservers("example.com"); !slices.Equal(got, []string(porkbunDefaultNameservers)) {
						return fmt.Errorf("expected example.com to be reset to defaults, got %v", got)
					}
					return nil
				},
			},
		},
	})
}

func TestUnitNameserversResource_emptyListRejectedAtPlan(t *testing.T) {
	fake := newFakePorkbun(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config:      nameserversConfig(),
				PlanOnly:    true,
				ExpectError: regexp.MustCompile(`(?s)nameservers.*at least 1`),
			},
		},
	})
}

func TestUnitSSLEphemeralResource(t *testing.T) {
	fake := newFakePorkbun(t)
	factories := fake.factories()
	factories["echo"] = echoprovider.NewProviderServer()

	// The echo provider copies the ephemeral result into state so it can be
	// checked; the ephemeral resource itself never reaches state.
	resource.UnitTest(t, resource.TestCase{
		TerraformVersionChecks: []tfversion.TerraformVersionCheck{
			tfversion.SkipBelow(tfversion.Version1_10_0),
		},
		ProtoV6ProviderFactories: factories,
		Steps: []resource.TestStep{
			{
				Config: providerConfig + `
ephemeral "porkbun_ssl" "test" {
  domain = "example.com"
}

provider "echo" {
  data = ephemeral.porkbun_ssl.test
}

resource "echo" "test" {}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("echo.test", tfjsonpath.New("data").AtMapKey("domain"), knownvalue.StringExact("example.com")),
					statecheck.ExpectKnownValue("echo.test", tfjsonpath.New("data").AtMapKey("private_key"), knownvalue.StringRegexp(regexp.MustCompile(`BEGIN PRIVATE KEY`))),
				},
			},
		},
	})
}

func urlForwardConfig(attrs string) string {
	return providerConfig + fmt.Sprintf(`
resource "porkbun_url_forward" "test" {
  domain       = "example.com"
  location     = "https://target.example.net"
  type         = "temporary"
  include_path = false
  wildcard     = false
%s
}
`, attrs)
}

func TestUnitURLForwardResource_omittedSubdomain(t *testing.T) {
	fake := newFakePorkbun(t)

	// Leaving subdomain out used to plan a replacement on every run; the
	// harness's empty-plan check after apply covers that.
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: urlForwardConfig(""),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("porkbun_url_forward.test", tfjsonpath.New("subdomain"), knownvalue.StringExact("")),
				},
			},
			{
				ResourceName:        "porkbun_url_forward.test",
				ImportState:         true,
				ImportStateVerify:   true,
				ImportStateIdPrefix: "example.com:",
			},
		},
		CheckDestroy: func(*terraform.State) error {
			if n := fake.forwardCount("example.com"); n != 0 {
				return fmt.Errorf("expected no forwards after destroy, found %d", n)
			}
			return nil
		},
	})
}

func TestUnitURLForwardResource_tracksByID(t *testing.T) {
	fake := newFakePorkbun(t)
	// A pre-existing forward on the same subdomain must not be mistaken for
	// the one Terraform creates, nor be the one an import picks up.
	existing := fake.addForward("example.com", fakeForward{
		Subdomain: "www", Location: "https://old.example.net", Type: "permanent", IncludePath: "no", Wildcard: "no",
	})

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: urlForwardConfig(`subdomain = "www"`),
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("porkbun_url_forward.test", tfjsonpath.New("location"), knownvalue.StringExact("https://target.example.net")),
					statecheck.ExpectKnownValue("porkbun_url_forward.test", tfjsonpath.New("id"), knownvalue.NotNull()),
				},
				Check: func(s *terraform.State) error {
					if got := s.RootModule().Resources["porkbun_url_forward.test"].Primary.ID; got == existing {
						return fmt.Errorf("resource picked up the pre-existing forward %s", existing)
					}
					return nil
				},
			},
			{
				ResourceName:        "porkbun_url_forward.test",
				ImportState:         true,
				ImportStateVerify:   true,
				ImportStateIdPrefix: "example.com:",
			},
		},
	})
}

func TestUnitDataSources(t *testing.T) {
	fake := newFakePorkbun(t)
	fake.domains = []fakeDomain{
		{Name: "example.com", Labels: []map[string]string{{"id": "1", "title": "prod", "color": "#ff0000"}}},
		{Name: "example.org"},
	}
	fake.ns["example.com"] = []string{"ns1.example.net", "ns2.example.net"}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: providerConfig + `
data "porkbun_domain" "test" {
  domain = "Example.COM"
}

data "porkbun_domains" "all" {}

data "porkbun_domains" "no_labels" {
  include_labels = false
}

data "porkbun_nameservers" "test" {
  domain = "example.com"
}

data "porkbun_ssl" "test" {
  domain = "example.com"
}
`,
				ConfigStateChecks: []statecheck.StateCheck{
					statecheck.ExpectKnownValue("data.porkbun_domain.test", tfjsonpath.New("domain"), knownvalue.StringExact("example.com")),
					statecheck.ExpectKnownValue("data.porkbun_domain.test", tfjsonpath.New("tld"), knownvalue.StringExact("com")),
					statecheck.ExpectKnownValue("data.porkbun_domain.test", tfjsonpath.New("security_lock"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("data.porkbun_domain.test", tfjsonpath.New("auto_renew"), knownvalue.Bool(true)),
					statecheck.ExpectKnownValue("data.porkbun_domain.test", tfjsonpath.New("not_local"), knownvalue.Bool(false)),
					statecheck.ExpectKnownValue("data.porkbun_domain.test", tfjsonpath.New("labels"), knownvalue.ListSizeExact(1)),
					statecheck.ExpectKnownValue("data.porkbun_domains.all", tfjsonpath.New("domains"), knownvalue.ListSizeExact(2)),
					statecheck.ExpectKnownValue("data.porkbun_domains.all", tfjsonpath.New("domains").AtSliceIndex(0).AtMapKey("labels"), knownvalue.ListSizeExact(1)),
					statecheck.ExpectKnownValue("data.porkbun_domains.no_labels", tfjsonpath.New("domains").AtSliceIndex(0).AtMapKey("labels"), knownvalue.ListSizeExact(0)),
					statecheck.ExpectKnownValue("data.porkbun_nameservers.test", tfjsonpath.New("nameservers"), knownvalue.SetExact([]knownvalue.Check{
						knownvalue.StringExact("ns1.example.net"), knownvalue.StringExact("ns2.example.net"),
					})),
					statecheck.ExpectSensitiveValue("data.porkbun_ssl.test", tfjsonpath.New("private_key")),
					statecheck.ExpectKnownValue("data.porkbun_ssl.test", tfjsonpath.New("certificate_chain"), knownvalue.StringRegexp(regexp.MustCompile(`BEGIN CERTIFICATE`))),
				},
			},
		},
	})
}

func TestUnitDomainDataSource_notFound(t *testing.T) {
	fake := newFakePorkbun(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config:      providerConfig + `data "porkbun_domain" "test" { domain = "missing.example" }`,
				ExpectError: regexp.MustCompile(`Domain Not Found`),
			},
		},
	})
}

func TestUnitProvider_missingCredentials(t *testing.T) {
	fake := newFakePorkbun(t)
	t.Setenv("PORKBUN_API_KEY", "")
	t.Setenv("PORKBUN_SECRET_API_KEY", "")

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config:      `data "porkbun_domains" "all" {}`,
				ExpectError: regexp.MustCompile(`Missing Porkbun API Key`),
			},
		},
	})
}

func TestUnitProvider_negativeMaxRetries(t *testing.T) {
	fake := newFakePorkbun(t)

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: fake.factories(),
		Steps: []resource.TestStep{
			{
				Config: `
provider "porkbun" {
  api_key        = "pk1_test"
  secret_api_key = "sk1_test"
  max_retries    = -1
}

data "porkbun_domains" "all" {}
`,
				ExpectError: regexp.MustCompile(`Invalid Max Retries Count`),
			},
		},
	})
}
