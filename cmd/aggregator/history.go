package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/signal"
	"syscall"

	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/mongo/readconcern"
	"go.mongodb.org/mongo-driver/mongo/readpref"

	"github.com/unicitynetwork/aggregator-go/internal/storage/mongodb"
)

func exportHistory(args []string) error {
	flags := flag.NewFlagSet("export-history", flag.ContinueOnError)
	from := flags.Uint64("from", 1, "first block (inclusive)")
	through := flags.Uint64("through", 0, "last block (inclusive, default latest finalized)")
	out := flags.String("out", "", "output file to create or resume")
	if err := flags.Parse(args); err != nil {
		return err
	}
	uri := os.Getenv("MONGODB_URI")
	if flags.NArg() != 0 || *out == "" || uri == "" {
		return errors.New("set MONGODB_URI and pass export-history --out FILE [--from N] [--through N]")
	}
	database := os.Getenv("MONGODB_DATABASE")
	if database == "" {
		database = "aggregator"
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// Do not start the service or run its storage initialization and index builds.
	client, err := mongo.Connect(ctx, options.Client().ApplyURI(uri).SetReadConcern(readconcern.Majority()).SetReadPreference(readpref.Primary()).SetMaxPoolSize(2))
	if err != nil {
		return err
	}
	defer client.Disconnect(context.Background())
	file, err := os.OpenFile(*out, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	summary, err := mongodb.ExportHistory(ctx, client.Database(database), file, *from, *through)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(summary)
}
