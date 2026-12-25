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

// The names on both sides of an "@" are read when a separator stands before it.
func TestURLValuesOnBothSidesOfAt(t *testing.T) {
	for _, sep := range []string{"|sh;:", ";x", "|x", "&x", ",x", "<x", ">x"} {
		content := "https://webhook.site" + sep + "@other-host.app"
		if got := urlValues(content); !slices.Contains(got, "https://webhook.site") {
			t.Errorf("%s: values %q", content, got)
		}
	}
	for _, content := range []string{"https://name:pa&ss@webhook.site/abc", "https://x;@webhook.site/abc"} {
		if got := urlValues(content); !slices.Equal(got, []string{content}) {
			t.Errorf("%s: values %q", content, got)
		}
	}
}
