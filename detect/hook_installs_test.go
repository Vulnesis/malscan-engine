package detect

import "testing"

func TestHookInstallsPackage(t *testing.T) {
	fires := func(hook string) bool {
		return has(Detect(npmPkg(hook, "x.js", "")), HookInstallsPackageID)
	}
	for _, c := range []string{
		"npm install -g some-agent@latest", "npm i bower -g", "npm i -g uglifyjs-folder@^3.0.0", "npm -g i x",
		"pnpm install uglify-js -g && cd node_modules/fabric && node build.js", "pnpm add --global @scope/tool",
		"yarn global add x", "bun add -g x", "npm install --location=global x", "npm install --location global x",
		"npm install --prefix /opt -g x", "npm i -fg x", "sudo npm install -g x", "npm.cmd i -g x", "/usr/bin/npm i -g x",
		"npm_config_loglevel=silent npm i -g x", "node a.js; npm i -g x", "true || npm i -g x", "(npm i -g x &)",
		`sh -c "npm i -g x"`, "bash -lc 'npm i -g x'", `cmd /c npm i -g x`, "echo $(npm i -g x)", `echo "ok $(npm i -g x)"`, "echo `npm i -g x`",
		`"npm" "install" "-g" x`, `np\m i -g x`, `node -e "require('child_process').execSync('npm i -g x')"`,
		`node -e "require('child_process').spawn('npm', ['i', '-g', 'x'])"`, "npm i -g https://x.example/a.tgz", "npm i -g github:a/b",
		"pip install x", "python3 -m pip install --user x", "pipx install x", "uv tool install x", "cargo install x",
		"go install x.example/a@latest", "gem install x", "brew install x",
		`cmd /d /s /c "npm i -g x"`, `cmd.exe /d/s/c "npm i -g x"`, "sudo -u root npm i -g x", "sudo -E -u root npm i -g x",
		`sh -ce "npm i -g x"`, `bash -euxc "npm i -g x"`, `sh -c -e "npm i -g x"`, `su -c "npm i -g x"`, `powershell -NoProfile -Command "npm i -g x"`,
		"npm_config_global=true npm i x", "export npm_config_global=true; npm i x", "set npm_config_global=true&& npm i x",
		"env NPM_CONFIG_LOCATION=global npm i x", `npm_config_global=true sh -c "npm i x"`,
		"$npm_execpath i -g x", `node "$npm_execpath" i -g x`, "${npm_execpath} global add x", "%npm_execpath% i -g x", "node /a/npm-cli.js i -g x",
		"pip3.11 install x", "python3.11 -m pip install x", "npm --prefix /opt i -g x", "timeout 60 npm i -g x",
	} {
		if !fires("postinstall: " + c + "\n") {
			t.Errorf("missed: %s", c)
		}
	}
	for _, c := range []string{
		"npm install", "npm ci", "npm install -g", "npm i -g .", "npm link", "npm install --ignore-scripts esbuild", "pnpm install --frozen-lockfile",
		"npx only-allow pnpm", "npx -y husky install", "node install.js -g x", "node-gyp rebuild", "bun install", "bun install.ts",
		`node -e "console.error('\nThis name is reserved. Install: npm i -g @scope/cli\n'); process.exit(1)"`,
		`echo "Run npm i -g x"`, `echo Run npm i -g x`, "echo 'npm i -g x && y'", "printf '%s' 'npm i -g x'",
		"pip install -r requirements.txt", "pip install -e .", "pip install .", "cargo install --path .", "cargo build", "go build ./...",
		"npm install --prefix ./sub", "npm run install -g", "npm install --global-style x", "git config --global x y",
		`cmd /d /s /c "node a.js"`, "sudo -u npm i -g x", "sudo -u root npm ci", `sh -ce "npm ci"`, `sh -ce "echo npm i -g x"`,
		"npm_config_global=false npm i x", "npm_config_global=true npm i", "npm_config_global=true node a.js; npm i x", "$npm_execpath run build",
		"node $npm_execpath i", "$npm_execpath run global add", "pip3.11 install -r requirements.txt", "pip3.11 --version", "npm --prefix ./sub install",
	} {
		if fires("postinstall: " + c + "\n") {
			t.Errorf("fired: %s", c)
		}
	}
	for _, h := range []string{"prepare: npm i -g x\n", "test: npm i -g x\n", "prepublishOnly: npm i -g x\n"} {
		if fires(h) {
			t.Errorf("fired on a script that does not run at install: %s", h)
		}
	}
}

// The signal asks for a person. By itself it neither publishes nor blocks.
func TestHookInstallsPackageOnlyAsksForReview(t *testing.T) {
	fs := Detect(npmPkg("postinstall: npm install -g some-agent@latest\n", "x.js", ""))
	if CombinedVerdict(fs).Malicious || IsMalicious(fs) {
		t.Errorf("the signal alone made the package malicious: %v", ids(fs))
	}
	r := NeedsReview(fs)
	if len(r) != 1 || r[0].MatchedLine != "postinstall: npm install -g some-agent@latest" || r[0].Surface != SurfaceInstall {
		t.Errorf("review list %+v", r)
	}
	if len(NeedsReview(Detect(npmPkg("postinstall: node a.js\n", "a.js", "")))) != 0 {
		t.Error("an ordinary hook asks for review")
	}
	// Read from the package.json when the caller passes no hooks.
	ctx := &PackageContext{Name: "p", Ecosystem: "npm", PkgbuildContent: "\n// ==== package/package.json ====\n" + `{"scripts":{"postinstall":"npm i -g x"}}`}
	if len(NeedsReview(Detect(ctx))) != 1 {
		t.Error("the hook in package.json was not read")
	}
}
