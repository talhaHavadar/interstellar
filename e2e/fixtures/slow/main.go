// Command slow is a test-fixture wormhole whose only tool blocks for a
// caller-chosen time, so e2e tests can hold a tool call in flight.
package main

import (
	"context"
	"time"

	"github.com/talhaHavadar/interstellar/pkg/wormhole"
)

type waitInput struct {
	Millis int `json:"millis" jsonschema:"how long to block, in milliseconds"`
}

func main() {
	w := wormhole.New("slow", "0.1.0", "Test fixture: blocks for a requested time.")
	wormhole.AddTool(w, wormhole.Tool[waitInput]{
		Name:         "wait",
		Description:  "Block for the given number of milliseconds.",
		Capabilities: []wormhole.Capability{wormhole.CapRead},
		Handler: func(ctx context.Context, call *wormhole.Call, in waitInput) (any, error) {
			select {
			case <-time.After(time.Duration(in.Millis) * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return map[string]int{"waited": in.Millis}, nil
		},
	})
	w.Serve()
}
