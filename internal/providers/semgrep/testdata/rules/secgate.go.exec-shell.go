package sample

import (
	"context"
	"os/exec"
)

func run(ctx context.Context, name string) {
	// ruleid: secgate.go.exec-shell
	_ = exec.Command("sh", "-c", "ls "+name).Run()
	// ruleid: secgate.go.exec-shell
	_ = exec.CommandContext(ctx, "bash", "-c", name).Run()
	// ok: secgate.go.exec-shell
	_ = exec.Command("sh", "-c", "ls -l").Run()
	// ok: secgate.go.exec-shell
	_ = exec.Command("ls", name).Run()
}
