// Command balistid is the unprivileged command-line client.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Balistid/balistid-blue/internal/buildinfo"
	"github.com/Balistid/balistid-blue/internal/status"
)

func main() { os.Exit(run(os.Args[1:], status.RecordHost())) }

// run is the exit status: 0 OK, 1 a floor or a record that is not OK, 2 a usage or output error.
func run(args []string, record status.RecordSources) int {
	switch {
	case len(args) == 1 && args[0] == "version":
		fmt.Println(buildinfo.String())
		return 0
	case len(args) == 1 && args[0] == "status", len(args) == 2 && args[0] == "status" && args[1] == "--json":
		return show(status.Check(context.Background(), status.Host()), len(args) == 2)
	case len(args) == 2 && args[0] == "status" && args[1] == "record",
		len(args) == 3 && args[0] == "status" && args[1] == "record" && args[2] == "--json":
		return show(status.CheckRecord(context.Background(), record), len(args) == 3)
	}
	fmt.Fprintln(os.Stderr, "usage: balistid version | balistid status [record] [--json]")
	return 2
}

func show(res status.Result, asJSON bool) int {
	write := status.WriteText
	if asJSON {
		write = status.WriteJSON
	}
	if err := write(os.Stdout, res); err != nil {
		fmt.Fprintln(os.Stderr, "balistid: "+err.Error())
		return 2
	}
	if !res.OK {
		return 1
	}
	return 0
}
