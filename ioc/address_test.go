package ioc

import (
	"slices"
	"testing"
)

func TestURLValuesEndAtSeparator(t *testing.T) {
	const hook = "https://webhook.site/abc"
	for content, want := range map[string][]string{
		"https://x;@webhook.site/abc":           {"https://x;@webhook.site/abc"},
		"https://x&y|z@webhook.site/abc;ls":     {"https://x&y|z@webhook.site/abc"},
		hook + ";ls":                            {hook},
		hook + "|sh":                            {hook},
		hook + "&&sh":                           {hook},
		hook + "&":                              {hook},
		hook + "&id":                            {hook},
		hook + ";https://transfer.sh/x":         {hook, "https://transfer.sh/x"},
		hook + ",https://transfer.sh/x":         {hook, "https://transfer.sh/x"},
		hook + "&&curl&&https://transfer.sh/x":  {hook, "https://transfer.sh/x"},
		"https://other-host.app;" + hook:        {hook},
		hook + "?a=1&b=2,3":                     {hook + "?a=1&b=2,3"},
		hook + "?next=a,https://other-host.app": {hook + "?next=a,https://other-host.app"},
		hook + "?a=1;https://transfer.sh/x":     {hook + "?a=1", "https://transfer.sh/x"},
	} {
		var got []string
		for _, i := range ExtractIOCs(&RepoData{PkgbuildContent: content}) {
			if i.Type == "exfil-endpoint" {
				got = append(got, i.Value)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: values %q, want %q", content, got, want)
		}
	}
}
