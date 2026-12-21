package checkov

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/seraphicness/secgate/internal/core"
	"github.com/seraphicness/secgate/internal/providers/ptest"
	"github.com/seraphicness/secgate/internal/toolchain"
)

// The trees the tests examine. Each is examined by the real image in integration_test.go, which records
// Checkov's output in testdata/<name>.* when SECGATE_CHECKOV_RECORD=1; replay_test.go feeds those recordings to
// the provider without Docker. Both build the same tree and use the same canary name, so a recording is exactly
// what the image said about that tree.

// recordedCanary is the canary folder's name in every recording.
const recordedCanary = "canary-recorded"

func fixedCanary() (string, error) { return recordedCanary, nil }

const openSG = `resource "aws_security_group" "open" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`

const privilegedPod = `apiVersion: v1
kind: Pod
metadata:
  name: p
spec:
  containers:
    - name: c
      image: example
      securityContext:
        privileged: true
`

// treeInsecure has one weakness for several frameworks, one of them in a hidden folder.
func treeInsecure(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "infra/main.tf", openSG)
	ptest.WriteFile(t, dir, ".deploy/main.tf", openSG)
	ptest.WriteFile(t, dir, "Dockerfile", "FROM alpine:3.20\nUSER root\n")
	ptest.WriteFile(t, dir, "k8s/pod.yaml", privilegedPod)
	ptest.WriteFile(t, dir, ".github/workflows/ci.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n")
	return dir
}

// treeSuppressed hides weaknesses in every way the pinned Checkov knows.
func treeSuppressed(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// A configuration file that skips a check outright, without a trace in the report.
	ptest.WriteFile(t, dir, ".checkov.yaml", "skip-check:\n  - CKV_AWS_23\n  - CKV_DOCKER_8\n")
	ptest.WriteFile(t, dir, "tf/main.tf", `resource "aws_security_group" "open" {
  # checkov:skip=CKV_AWS_24:the port is fine
  # bridgecrew:skip=CKV2_AWS_5
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
	ptest.WriteFile(t, dir, "Dockerfile", "# checkov:skip=CKV_DOCKER_2:no healthcheck needed\nFROM alpine:3.20\nUSER root\n")
	ptest.WriteFile(t, dir, "k8s/pod.yaml", `apiVersion: v1
kind: Pod
metadata:
  name: p
  annotations:
    checkov.io/skip1: CKV_K8S_16=it must be privileged
    bridgecrew.io/skip2: CKV_K8S_20
spec:
  containers:
    - name: c
      image: example
      securityContext:
        privileged: true
`)
	ptest.WriteFile(t, dir, "cfn/template.yaml", `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Open:
    Type: AWS::EC2::SecurityGroup
    Metadata:
      checkov:
        skip:
          - id: CKV_AWS_24
            comment: fine
    Properties:
      GroupDescription: open
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
`)
	ptest.WriteFile(t, dir, "cfn/template.json", `{
  "Resources": {
    "Open": {
      "Type": "AWS::EC2::SecurityGroup",
      "Metadata": {"bridgecrew": {"skip": [{"id": "CKV_AWS_24"}]}},
      "Properties": {
        "GroupDescription": "open",
        "SecurityGroupIngress": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"}]
      }
    }
  }
}
`)
	ptest.WriteFile(t, dir, "arm/template.json", `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "resources": [
    {
      "type": "Microsoft.Storage/storageAccounts",
      "apiVersion": "2021-04-01",
      "name": "open",
      "location": "west",
      "metadata": {"checkov": ["CKV_AZURE_3:not needed"]},
      "properties": {"supportsHttpsTrafficOnly": false}
    }
  ]
}
`)
	ptest.WriteFile(t, dir, ".github/workflows/ci.yml", "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      # checkov:skip=CKV_GHA_2\n      - run: echo \"${{ github.event.issue.title }}\"\n")
	return dir
}

// treeGaps holds what Checkov leaves out or cannot read.
func treeGaps(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	ptest.WriteFile(t, dir, "tf/main.tf", `module "remote" {
  source  = "terraform-aws-modules/s3-bucket/aws"
  version = "4.0.0"
}

module "git" {
  source = "git::https://example.invalid/org/modules.git//vpc?ref=v1.0.0"
}

module "missing" {
  source = "./does-not-exist"
}

module "outside" {
  source = "../../elsewhere"
}

module "local" {
  source = "./mod"
}
`)
	ptest.WriteFile(t, dir, "tf/mod/main.tf", "resource \"aws_ebs_volume\" \"v\" {\n  availability_zone = \"a\"\n  size              = 1\n}\n")
	ptest.WriteFile(t, dir, "tf/broken.tf", "resource \"aws_s3_bucket\" \"broken\" {\n")
	ptest.WriteFile(t, dir, "Dockerfile-prod", "FROM alpine:3.20\n")
	ptest.WriteFile(t, dir, "empty/Dockerfile", "")
	ptest.WriteFile(t, dir, ".github/workflows/broken.yml", "on: [push\n")
	ptest.WriteFile(t, dir, ".github/workflows/notaworkflow.yml", "name: x\nfoo: bar\n")
	ptest.WriteFile(t, dir, "settings.json", "{\n  // a comment\n  \"a\": 1\n}\n")
	ptest.WriteFile(t, dir, "chart/Chart.yaml", "apiVersion: v2\nname: web\nversion: 0.1.0\n")
	ptest.WriteFile(t, dir, "chart/values.yaml", "image: example\n")
	ptest.WriteFile(t, dir, "chart/templates/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: {{ .Values.image }}\n      securityContext:\n        privileged: true\n")
	ptest.WriteFile(t, dir, "overlay/kustomization.yaml", "resources:\n  - pod.yaml\n")
	ptest.WriteFile(t, dir, "overlay/pod.yaml", privilegedPod)
	return dir
}

var trees = map[string]func(*testing.T) string{
	"insecure":   treeInsecure,
	"suppressed": treeSuppressed,
	"gaps":       treeGaps,
}

// recording returns a runner that runs the real image and, when asked to, keeps what it said.
func recording(t *testing.T, tools *toolchain.Toolchain, name string) containerRunner {
	return func(ctx context.Context, c toolchain.Container) (*toolchain.Output, error) {
		out, err := tools.RunContainer(ctx, c)
		if err != nil || os.Getenv("SECGATE_CHECKOV_RECORD") != "1" {
			return out, err
		}
		if out.ExitCode != 1 {
			t.Fatalf("exit code %d, not recorded", out.ExitCode)
		}
		base := filepath.Join("testdata", name)
		writeGzip(t, base+".stdout.json.gz", out.Stdout)
		writeGzip(t, base+".stderr.txt.gz", out.Stderr)
		return out, nil
	}
}

// replaying returns a runner that hands back a recording.
func replaying(t *testing.T, name string) containerRunner {
	return func(ctx context.Context, c toolchain.Container) (*toolchain.Output, error) {
		base := filepath.Join("testdata", name)
		return &toolchain.Output{Stdout: readGzip(t, base+".stdout.json.gz"), Stderr: readGzip(t, base+".stderr.txt.gz"), ExitCode: 1}, nil
	}
}

func writeGzip(t *testing.T, name string, data []byte) {
	t.Helper()
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readGzip(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// findingIDs lists "<id> @ <path>" for the findings of res.
func findingIDs(res *core.Result) map[string]int {
	out := make(map[string]int)
	for _, f := range res.Findings {
		out[f.ID+" @ "+f.Location.Path]++
	}
	return out
}
