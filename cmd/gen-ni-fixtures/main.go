// Command gen-ni-fixtures generates the shared non-inclusion corpus.
// Write new output into a new version directory.
//
//	UC_FIXTURE_AGGREGATOR_COMMIT=$(git rev-parse HEAD) go run ./cmd/gen-ni-fixtures -out testdata/non-inclusion/v3
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/unicitynetwork/aggregator-go/internal/consolidationcorpus"
	"github.com/unicitynetwork/aggregator-go/internal/nifixture"
)

func main() {
	out := flag.String("out", "", "Write new output into a new version directory.")
	flag.Parse()
	if *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	files, err := nifixture.Generate(os.Getenv("UC_FIXTURE_AGGREGATOR_COMMIT"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if err := consolidationcorpus.Files(files).WriteNewDir(*out); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %d files to %s\n", len(files), *out)
}
