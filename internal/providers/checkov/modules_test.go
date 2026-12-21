package checkov

import (
	"strings"
	"testing"
)

func TestFindModules(t *testing.T) {
	src := `# top
module "registry" {
  source  = "terraform-aws-modules/s3-bucket/aws"
  version = "4.0.0"
}

module "nested" { # comment
  providers = {
    aws = aws.x
  }
  source = "./sub"
}

module "deep" {
  inner = {
    source = "./not-the-source"
  }
  source = "../up/../shared"
}

module "outside" {
  source = "../../away"
}

module "oneline" { source = "./skipped" }

module "computed" {
  source = var.where
}

module "after" {
  source = "git::https://user:token@example.invalid/org/repo.git//x?ref=v1"
}
`
	mods := findModules("infra/main.tf", []byte(src))
	got := map[string]moduleRef{}
	for _, m := range mods {
		got[m.name] = m
	}
	if len(mods) != 5 {
		t.Fatalf("%d modules: %+v", len(mods), mods)
	}
	for _, tc := range []struct {
		name, source, target, container string
		line                            int
		local, outside                  bool
	}{
		{"registry", "terraform-aws-modules/s3-bucket/aws", "", "", 2, false, false},
		{"nested", "./sub", "infra/sub", "/scan/tree/infra/sub", 7, true, false},
		{"deep", "../up/../shared", "shared", "/scan/tree/shared", 14, true, false},
		{"outside", "../../away", "", "/scan/away", 21, true, true},
		{"after", "git::https://user:token@example.invalid/org/repo.git//x?ref=v1", "", "", 31, false, false},
	} {
		m, ok := got[tc.name]
		if !ok {
			t.Errorf("module %s not found", tc.name)
			continue
		}
		if m.source != tc.source || m.target != tc.target || m.container != tc.container || m.line != tc.line || m.local != tc.local || m.outside != tc.outside || m.file != "infra/main.tf" {
			t.Errorf("module %s: %+v", tc.name, m)
		}
	}
}

func TestFindModulesBound(t *testing.T) {
	src := "module \"far\" {\n" + strings.Repeat("  # filler\n", maxModuleLines+1) + "  source = \"./x\"\n}\n"
	if mods := findModules("a.tf", []byte(src)); len(mods) != 0 {
		t.Errorf("a source beyond the bound was taken: %+v", mods)
	}
	src = "module \"near\" {\n" + strings.Repeat("  # filler\n", maxModuleLines-2) + "  source = \"./x\"\n}\n"
	if mods := findModules("a.tf", []byte(src)); len(mods) != 1 {
		t.Errorf("a source within the bound was missed")
	}
	// A block that closes before any source ends the search.
	if mods := findModules("a.tf", []byte("module \"x\" {\n}\nresource \"r\" \"y\" {\n  source = \"./z\"\n}\n")); len(mods) != 0 {
		t.Errorf("a source after the block was taken: %+v", mods)
	}
}

func TestResolveModuleRoot(t *testing.T) {
	m := resolveModule(moduleRef{file: "main.tf", source: "../x"})
	if !m.outside || m.container != "/scan/x" {
		t.Errorf("%+v", m)
	}
	m = resolveModule(moduleRef{file: "main.tf", source: "./x"})
	if m.outside || m.target != "x" {
		t.Errorf("%+v", m)
	}
	m = resolveModule(moduleRef{file: "a/main.tf", source: ".."})
	if m.outside || m.target != "." || !m.local {
		t.Errorf("%+v", m)
	}
	m = resolveModule(moduleRef{file: "main.tf", source: "/abs/path"})
	if m.local {
		t.Errorf("an absolute path is not a local source to Terraform: %+v", m)
	}
}

func TestModuleMatches(t *testing.T) {
	remote := resolveModule(moduleRef{file: "main.tf", source: "terraform-aws-modules/s3-bucket/aws"})
	local := resolveModule(moduleRef{file: "tf/main.tf", source: "./does-not-exist"})
	outside := resolveModule(moduleRef{file: "tf/main.tf", source: "../../elsewhere"})
	for _, tc := range []struct {
		m     moduleRef
		named string
		want  bool
	}{
		{remote, "terraform-aws-modules/s3-bucket/aws:4.0.0", true},
		{remote, "terraform-aws-modules/s3-bucket/aws", true},
		{remote, "terraform-aws-modules/s3-bucket/aws-extra:1", false},
		{remote, "other/s3-bucket/aws:4.0.0", false},
		{local, "/scan/tree/tf/does-not-exist:latest", true},
		{local, "/scan/tree/tf/does-not-exist", true},
		{local, "/scan/tree/tf/does-not-exist-2", false},
		{local, "./does-not-exist", false},
		{outside, "/scan/elsewhere:latest", true},
		{outside, "/scan/tree/elsewhere", false},
	} {
		if got := tc.m.matches(tc.named); got != tc.want {
			t.Errorf("%+v matches %q = %v", tc.m, tc.named, got)
		}
	}
}

func TestShownSource(t *testing.T) {
	for in, want := range map[string]string{
		"terraform-aws-modules/s3-bucket/aws":                            "terraform-aws-modules/s3-bucket/aws",
		"git::https://user:token@example.invalid/org/repo.git//x?ref=v1": "git::https://example.invalid/org/repo.git//x",
		"https://example.invalid/m.zip?token=abc#frag":                   "https://example.invalid/m.zip",
		"git@example.invalid:org/repo.git?ref=v2":                        "example.invalid:org/repo.git",
		"s3::https://bucket.example.invalid/key":                         "s3::https://bucket.example.invalid/key",
		"https://%zz":                                                    "(주소를 해석할 수 없어요)",
		"line\nbreak‮":                                                   "line break",
	} {
		if got := shownSource(in); got != want {
			t.Errorf("shownSource(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzFindModules(f *testing.F) {
	f.Add([]byte("module \"a\" {\n  source = \"./b\"\n}\n"))
	f.Add([]byte("module \"a\" {\n  source = \"../../../c\"\n}\n"))
	f.Add([]byte("module \"a\" {\n{\n}\n}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, m := range findModules("x/main.tf", data) {
			if m.local && !m.outside && (strings.HasPrefix(m.target, "../") || m.target == "..") {
				t.Fatalf("a target outside the tree is not marked: %+v", m)
			}
			if m.local && !strings.HasPrefix(m.container, "/") {
				t.Fatalf("container path is not absolute: %+v", m)
			}
			s := shownSource(m.source)
			if strings.ContainsAny(s, "\n\r?") {
				t.Fatalf("shown source keeps a line break or query: %q", s)
			}
		}
	})
}
