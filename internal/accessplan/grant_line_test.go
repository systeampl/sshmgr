package accessplan

import (
	"testing"
	"time"

	"github.com/systeampl/sshmgr/cloudcontract"
	"github.com/systeampl/sshmgr/internal/config"
)

func TestOnlyTheKeyOfTheGrantIsWritten(t *testing.T) {
	good, fingerprint := testPublicKey(t)
	evil, _ := testPublicKey(t)
	cfg := &config.Config{Hosts: map[string]config.HostConfig{"web": {Groups: []string{"prod"}}}}
	options := BuildOptions{Organization: "acme", Project: "prod", Selector: "group:prod", Aliases: []string{"web"}, Now: time.Now()}
	grant := func(id, key string) []cloudcontract.DesiredGrant {
		return []cloudcontract.DesiredGrant{{ID: id, IdentityRef: "alice@example.com", Fingerprint: fingerprint, PublicKey: key,
			Status: cloudcontract.GrantStatusActive, Target: cloudcontract.OnboardingTarget{Kind: "group", Selector: "prod", Account: "deploy"}}}
	}
	for name, bad := range map[string]struct{ id, key string }{
		"second key":             {"grant_a", good + "\n" + evil},
		"key after a return":     {"grant_a", good + "\r" + evil},
		"CA on a second line":    {"grant_a", good + "\ncert-authority " + evil},
		"comment line before":    {"grant_a", "# x\n" + good},
		"CA":                     {"grant_a", "cert-authority " + good},
		"option":                 {"grant_a", `command="id" ` + good},
		"another key":            {"grant_a", evil},
		"line break in the ID":   {"grant_a\n" + evil, good},
		"second word in the ID":  {"grant_a sshmgr:grant=grant_b", good},
		"escape sequence in key": {"grant_a", good + " a\x1b[2K"},
	} {
		if _, err := Build(testPlanSnapshot(t, nil), cfg, grant(bad.id, bad.key), options); err == nil {
			t.Errorf("%s: Build took it", name)
		}
		// A plan file can come from an older version.
		plan, err := Build(testPlanSnapshot(t, nil), cfg, grant("grant_a", good), options)
		if err != nil {
			t.Fatal(err)
		}
		operation := &plan.Changes[0].Operations[0]
		operation.GrantID, operation.Marker, operation.PublicKey = bad.id, "sshmgr:grant="+bad.id, bad.key
		if plan.PlanID, err = planID(plan); err != nil {
			t.Fatal(err)
		}
		if plan.Digest, err = digestPlan(plan); err != nil {
			t.Fatal(err)
		}
		if Validate(plan, time.Now()) == nil {
			t.Errorf("%s: Validate took it", name)
		}
		if out, err := ApplyContent(nil, plan.Changes[0]); err == nil {
			t.Errorf("%s: written: %q", name, out)
		}
		if _, err := RenderAnsible(plan); err == nil {
			t.Errorf("%s: in the playbook", name)
		}
	}
}
